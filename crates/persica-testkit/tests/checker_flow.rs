//! The authorization-code checker against a server that is known to answer.
//!
//! The checker success path runs against a self-contained test server whose
//! answers this test controls.
//! This test starts a TLS 1.3 listener with ALPN `h2` from the committed
//! development pair, answers the five exchanges that the checker performs, and
//! runs the checker binary against it. The listener reads no file that the test
//! did not write and trusts no authority, so the exchange is the one that the
//! checker drives and the answer is the one that the test defines.
//!
//! # Security invariant
//!
//! The listener binds a loopback address and closes when the test ends. It mints
//! one token with the committed fixture key, so the test asserts that the checker
//! verifies a signature that a second implementation produced rather than one
//! that the test replayed.

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo_crypto::{Es256SigningKey, sha256};
use http::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION, PRAGMA, SET_COOKIE};
use http::{HeaderValue, Request, Response, StatusCode};
use persica_testkit::scan::{parameter, push_pair};
use persica_testkit::suites::authorization_code;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ServerConfig, version};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// The client that the sample configuration registers.
const CLIENT_ID: &str = "sample-app";

/// The redirect value that the sample client registers.
const REDIRECT_URI: &str = "http://127.0.0.1:5173/callback";

/// The scope that the sample client registers.
const SCOPE: &str = "example:read";

/// The audience that the sample client registers.
const AUDIENCE: &str = "https://api.example.test";

/// The access token lifetime, in seconds.
const LIFETIME_SECONDS: u64 = 300;

/// The principal that the committed fixture credential belongs to.
const PRINCIPAL_NAME: &str = "demo";

/// The password that the committed fixture credential verifies.
const PRINCIPAL_PASSWORD: &str = "demo-password-for-development";

/// The identifier that the committed fixture key carries.
const KEY_ID: &str = "es256-fixture";

/// One parked authorization request.
///
/// # Security invariant
///
/// The value holds the challenge, the state, and the redirect that one request
/// carried, and the test alone writes it. A code names one parked request, so a
/// second redemption finds the flag that the first set.
struct Parked {
    /// The challenge that the request carried.
    challenge: String,
    /// The state that the request carried.
    state: String,
    /// The redirect value that the request carried.
    redirect: String,
    /// Whether a redemption already used the code.
    redeemed: bool,
}

/// The state of the stub server.
#[derive(Default)]
struct State {
    /// The parked requests, by code.
    parked: HashMap<String, Parked>,
    /// The number of handles and codes that the server minted.
    counter: u64,
}

impl State {
    /// Returns the next minted value.
    ///
    /// The value is the unpadded base64url of thirty-two bytes with the counter
    /// in the last eight, so a handle, a code, and a session identifier carry
    /// the shape that the checker bounds.
    fn next(&mut self) -> String {
        self.counter += 1;
        let mut bytes = [0_u8; 32];
        bytes[24..].copy_from_slice(&self.counter.to_be_bytes());
        URL_SAFE_NO_PAD.encode(bytes)
    }
}

/// Returns the path of one committed fixture.
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

#[test]
fn the_checker_completes_the_flow_against_a_server_that_answers() {
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback listener");
        let address = listener.local_addr().expect("a bound address");
        let base = format!("https://{address}");
        let acceptor = acceptor();
        let state = Arc::new(Mutex::new(State::default()));
        let server = tokio::spawn(serve(listener, acceptor, state, base.clone()));

        let certificate = fixture("tls/dev-certificate.pem");
        let report = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::task::spawn_blocking(move || authorization_code::run(&base, &certificate)),
        )
        .await
        .expect("the checker finishes inside the deadline")
        .expect("the checker task does not panic")
        .expect("the authorization-code suite passes against the stub server");
        server.abort();

        let output = report.lines.join("\n");
        for expected in [
            "ok: the fixture credential answers the consent prompt",
            "ok: the approval answers 303 with a location",
            "ok: the signature verifies over the bytes that the server sent",
            "ok: a second redemption of the same code answers invalid_grant",
            "ok: a code redeemed with another verifier answers invalid_grant",
            "ok: two grants carry distinct token identifiers",
            "ok: concurrent redemption of one code produces exactly one 200 and one 400 invalid_grant",
        ] {
            assert!(
                output.contains(expected),
                "the report carries: {expected}\n{output}"
            );
        }
    });
}

/// Builds the TLS configuration from the committed development pair.
///
/// # Security invariant
///
/// The configuration offers TLS 1.3 and `h2` and no other version or protocol,
/// so the listener answers only the transport that the checker requires.
fn acceptor() -> TlsAcceptor {
    let certificates: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(
        File::open(fixture("tls/dev-certificate.pem")).expect("the certificate is readable"),
    )
    .collect::<Result<_, _>>()
    .expect("the certificate is a PEM block");
    let key =
        PrivateKeyDer::from_pem_file(fixture("tls/dev-key.pem")).expect("the key is a PEM block");
    let provider = Arc::new(persica_tls::provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])
        .expect("TLS 1.3 is configured")
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .expect("the pair is consistent");
    config.alpn_protocols = vec![b"h2".to_vec()];
    TlsAcceptor::from(Arc::new(config))
}

/// Accepts connections and answers each request on its own connection task.
async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<Mutex<State>>,
    base: String,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let acceptor = acceptor.clone();
        let state = Arc::clone(&state);
        let base = base.clone();
        tokio::spawn(async move {
            answer(stream, acceptor, state, base).await;
        });
    }
}

/// Answers the requests of one connection.
async fn answer(stream: TcpStream, acceptor: TlsAcceptor, state: Arc<Mutex<State>>, base: String) {
    let Ok(stream) = acceptor.accept(stream).await else {
        return;
    };
    let Ok(mut connection) = h2::server::handshake(stream).await else {
        return;
    };
    while let Some(accepted) = connection.accept().await {
        let Ok((request, mut respond)) = accepted else {
            return;
        };
        let response = route(request, &state, &base).await;
        let (parts, body) = response.into_parts();
        let finished = body.is_empty();
        let response = Response::from_parts(parts, ());
        let Ok(mut send) = respond.send_response(response, finished) else {
            return;
        };
        if !finished {
            let _ = send.send_data(body.into_bytes().into(), true);
        }
    }
}

/// Reads the request body.
async fn body_of(mut body: h2::RecvStream) -> String {
    let mut collected = Vec::new();
    while let Some(chunk) = body.data().await {
        let Ok(chunk) = chunk else {
            break;
        };
        collected.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    String::from_utf8_lossy(&collected).into_owned()
}

/// Routes one request to the answer that the flow expects.
async fn route(
    request: Request<h2::RecvStream>,
    state: &Arc<Mutex<State>>,
    base: &str,
) -> Response<String> {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    let body = body_of(request.into_body()).await;
    match (method.as_str(), path.as_str()) {
        ("GET", "/.well-known/oauth-authorization-server") => json(discovery(base)),
        ("GET", "/oauth2/jwks") => json(key_set()),
        ("GET", "/oauth2/authorize") => sign_in(&query, state, base),
        ("POST", "/oauth2/authorize") => submission(&body, state, base),
        ("POST", "/oauth2/token") => exchange(&body, state, base),
        _ => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(String::new())
            .expect("a response"),
    }
}

/// Answers the discovery document.
fn discovery(base: &str) -> String {
    format!(
        concat!(
            r#"{{"issuer":"{base}","authorization_endpoint":"{base}/oauth2/authorize","#,
            r#""token_endpoint":"{base}/oauth2/token","jwks_uri":"{base}/oauth2/jwks","#,
            r#""response_types_supported":["code"],"response_modes_supported":["query"],"#,
            r#""grant_types_supported":["authorization_code"],"#,
            r#""token_endpoint_auth_methods_supported":["none"],"#,
            r#""scopes_supported":["example:read"],"subject_types_supported":["public"],"#,
            r#""id_token_signing_alg_values_supported":["ES256"]}}"#,
        ),
        base = base,
    )
}

/// Answers the key set of the committed fixture key.
fn key_set() -> String {
    let key = signing_key();
    let (x, y) = key.public_key().coordinates();
    format!(
        concat!(
            r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x}","y":"{y}","use":"sig","alg":"ES256","kid":"{kid}"}}]}}"#,
        ),
        x = URL_SAFE_NO_PAD.encode(x),
        y = URL_SAFE_NO_PAD.encode(y),
        kid = KEY_ID,
    )
}

/// Returns the committed fixture signing key.
fn signing_key() -> Es256SigningKey {
    let pem =
        std::fs::read_to_string(fixture("keys/es256-fixture.pem")).expect("the key is readable");
    Es256SigningKey::from_pkcs8_pem(&pem).expect("the key parses")
}

/// Parks one authorization request and answers the sign-in form.
fn sign_in(query: &str, state: &Arc<Mutex<State>>, base: &str) -> Response<String> {
    match park(query, state) {
        Ok(handle) => {
            let correlator = format!(
                "__Host-persica-correlator={handle}; Secure; HttpOnly; SameSite=Lax; Path=/"
            );
            response(
                200,
                &sign_in_page(&handle),
                &[
                    (&SET_COOKIE, correlator.as_str()),
                    (&CONTENT_TYPE, "text/html; charset=utf-8"),
                ],
            )
        }
        Err(Failure::Status(status)) => response(status.as_u16(), "", &[]),
        Err(Failure::Redirect { returned_state }) => {
            let mut destination = REDIRECT_URI.to_owned();
            push_pair(&mut destination, "error", "invalid_request", '?');
            if !returned_state.is_empty() {
                push_pair(&mut destination, "state", &returned_state, '&');
            }
            push_pair(&mut destination, "iss", base, '&');
            response(303, "", &[(&LOCATION, destination.as_str())])
        }
    }
}

/// Why the stub refused one authorization request.
enum Failure {
    /// The client or the redirect did not validate, so no destination exists.
    Status(StatusCode),
    /// The client and the redirect validated, so the denial reaches the client.
    Redirect {
        /// The state parameter echoed from the authorization request.
        returned_state: String,
    },
}

/// Parks one authorization request and returns the handle that binds it.
///
/// The order is the one RFC 6749 section 4.1.2.1 implies: the client and the
/// redirect validate first, and every failure after that reaches the client in
/// the redirect rather than on a page of this origin.
fn park(query: &str, state: &Arc<Mutex<State>>) -> Result<String, Failure> {
    let location = format!("https://stub/?{query}");
    let redirect =
        parameter(&location, "redirect_uri").ok_or(Failure::Status(StatusCode::BAD_REQUEST))?;
    if redirect != REDIRECT_URI {
        return Err(Failure::Status(StatusCode::BAD_REQUEST));
    }
    let client =
        parameter(&location, "client_id").ok_or(Failure::Status(StatusCode::BAD_REQUEST))?;
    if client != CLIENT_ID {
        return Err(Failure::Status(StatusCode::BAD_REQUEST));
    }
    let returned_state = parameter(&location, "state").unwrap_or_default();
    let challenge = parameter(&location, "code_challenge").ok_or_else(|| Failure::Redirect {
        returned_state: returned_state.clone(),
    })?;
    if parameter(&location, "code_challenge_method").as_deref() != Some("S256") {
        return Err(Failure::Redirect { returned_state });
    }
    let mut state = state.lock().expect("the state lock is held");
    let handle = state.next();
    state.parked.insert(
        handle.clone(),
        Parked {
            challenge,
            state: returned_state,
            redirect,
            redeemed: false,
        },
    );
    Ok(handle)
}

/// Answers one posted form.
fn submission(body: &str, state: &Arc<Mutex<State>>, base: &str) -> Response<String> {
    let handle = field(body, "handle").unwrap_or_default().to_owned();
    if field(body, "decision") == Some("approve") {
        let state = state.lock().expect("the state lock is held");
        let Some(parked) = state.parked.get(&handle) else {
            return response(400, "", &[]);
        };
        let mut location = parked.redirect.clone();
        let value = parked.state.clone();
        push_pair(&mut location, "code", &handle, '?');
        push_pair(&mut location, "state", &value, '&');
        push_pair(&mut location, "iss", base, '&');
        return response(
            303,
            "",
            &[(&LOCATION, location.as_str()), (&CACHE_CONTROL, "no-store")],
        );
    }
    if field(body, "username") != Some(PRINCIPAL_NAME)
        || field(body, "password") != Some(PRINCIPAL_PASSWORD)
    {
        return response(400, "", &[]);
    }
    let mut state = state.lock().expect("the state lock is held");
    let Some(parked) = state.parked.remove(&handle) else {
        return response(400, "", &[]);
    };
    // The handle rotates at sign-in, so the parked request follows the new
    // value and the consent prompt carries a handle that the first page did not.
    let consent = state.next();
    let session = state.next();
    state.parked.insert(consent.clone(), parked);
    let page = consent_page(&consent);
    let correlator =
        format!("__Host-persica-correlator={consent}; Secure; HttpOnly; SameSite=Lax; Path=/");
    let session =
        format!("__Host-persica-session={session}; Secure; HttpOnly; SameSite=Lax; Path=/");
    response(
        200,
        &page,
        &[
            (&SET_COOKIE, correlator.as_str()),
            (&SET_COOKIE, session.as_str()),
            (&CONTENT_TYPE, "text/html; charset=utf-8"),
        ],
    )
}

/// Answers one code exchange.
fn exchange(body: &str, state: &Arc<Mutex<State>>, base: &str) -> Response<String> {
    let code = field(body, "code").unwrap_or_default().to_owned();
    let verifier = field(body, "code_verifier").unwrap_or_default();
    let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
    let identifier = {
        let mut state = state.lock().expect("the state lock is held");
        let Some(parked) = state.parked.get_mut(&code) else {
            return refusal();
        };
        if parked.challenge != challenge || parked.redeemed {
            return refusal();
        }
        parked.redeemed = true;
        state.counter + 1
    };
    token_response(base, identifier)
}

/// Answers the protocol error that a refused exchange carries.
fn refusal() -> Response<String> {
    response(
        400,
        r#"{"error":"invalid_grant"}"#,
        &[(&CONTENT_TYPE, "application/json")],
    )
}

/// Mints one access token and answers the token response.
fn token_response(base: &str, identifier: u64) -> Response<String> {
    let issued = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the system clock follows the Unix epoch")
        .as_secs();
    let header = format!(r#"{{"alg":"ES256","kid":"{KEY_ID}","typ":"at+jwt"}}"#);
    let payload = format!(
        concat!(
            r#"{{"aud":"{audience}","client_id":"{client}","exp":{expires},"iat":{issued},"#,
            r#""iss":"{issuer}","jti":"token-{identifier}","scope":"{scope}","sub":"demo"}}"#,
        ),
        audience = AUDIENCE,
        client = CLIENT_ID,
        expires = issued + LIFETIME_SECONDS,
        issued = issued,
        issuer = base,
        scope = SCOPE,
        identifier = identifier,
    );
    let header = URL_SAFE_NO_PAD.encode(header);
    let payload = URL_SAFE_NO_PAD.encode(payload);
    let input = format!("{header}.{payload}");
    let signature = signing_key().sign(input.as_bytes());
    let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature));
    let body = format!(
        r#"{{"access_token":"{token}","token_type":"Bearer","expires_in":{LIFETIME_SECONDS},"scope":"{SCOPE}"}}"#,
    );
    response(
        200,
        &body,
        &[
            (&CONTENT_TYPE, "application/json"),
            (&CACHE_CONTROL, "no-store"),
            (&PRAGMA, "no-cache"),
        ],
    )
}

/// Returns the sign-in form with one handle.
fn sign_in_page(handle: &str) -> String {
    format!(
        concat!(
            r#"<!DOCTYPE html><html lang="en"><body><form method="post" action="/oauth2/authorize">"#,
            r#"<input type="hidden" name="handle" value="{handle}">"#,
            r#"<input id="username" name="username" type="text">"#,
            r#"<input id="password" name="password" type="password">"#,
            r#"<button type="submit">Sign in</button></form></body></html>"#,
        ),
        handle = handle,
    )
}

/// Returns the consent prompt with one handle.
fn consent_page(handle: &str) -> String {
    format!(
        concat!(
            r#"<!DOCTYPE html><html lang="en"><body><form method="post" action="/oauth2/authorize">"#,
            r#"<input type="hidden" name="handle" value="{handle}">"#,
            r#"<button type="submit" name="decision" value="approve">Approve</button>"#,
            r#"</form></body></html>"#,
        ),
        handle = handle,
    )
}

/// Returns the value of one field of a posted form.
///
/// The checker sends only unreserved characters in the fields that this stub
/// reads, so a byte comparison states the value and the stub needs no decoder.
fn field<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    for pair in body.split('&') {
        if let Some((key, value)) = pair.split_once('=')
            && key == name
        {
            return Some(value);
        }
    }
    None
}

/// Builds a JSON answer.
fn json(body: String) -> Response<String> {
    response(200, &body, &[(&CONTENT_TYPE, "application/json")])
}

/// Builds one answer with its headers.
fn response(status: u16, body: &str, headers: &[(&http::HeaderName, &str)]) -> Response<String> {
    let mut builder = Response::builder().status(status);
    if !headers.iter().any(|(name, _)| *name == CONTENT_TYPE) {
        builder = builder.header(CONTENT_TYPE, "text/plain");
    }
    for &(name, value) in headers {
        builder = builder.header(name, HeaderValue::from_str(value).expect("a header value"));
    }
    builder.body(body.to_owned()).expect("a response")
}
