//! End-to-end exchanges over a real socket.

mod support;

use core::time::Duration;
use std::path::Path;
use std::sync::Arc;

use carozo::{KeyDirectory, Signer};
use http::{Method, StatusCode};
use persica_server::keys::FileKeys;
use persica_server::server::Server;
use persica_server::service::{MAX_BODY_BYTES, Routes};
use support::{
    StubKeys, StubSigner, TempDir, TestServer, config_with_entropy, config_with_keys, epoch, get,
    handshake, parse_config_with_entropy, request, routes, tls, workspace_root,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// The body of a ready answer.
const READY_BODY: &str = "{\"status\":\"ready\",\"checks\":{\"signing\":\"ok\"}}";

/// The password that the temporary fixture verifier accepts.
const PASSWORD: &[u8] = b"the sample password";

/// The salt of the temporary fixture verifier.
const SALT: &[u8] = b"the sample salt for serving";

/// The slack that a deadline test allows on top of the deadline.
///
/// Every assertion states a bound and never an exact instant, so a loaded
/// machine cannot fail a test that the server bounded correctly.
const SLACK: Duration = Duration::from_secs(2);

/// The short deadline that the stalled tests configure, in milliseconds.
///
/// The value is long enough that the frames of a normal request complete well
/// inside it, and short enough that a test runs in a fraction of a second.
const STALLED_DEADLINE: Duration = Duration::from_millis(300);

/// Starts a server on a bound loopback port and returns it with its address.
///
/// The stub surface reads no key file, so the directory that the document names
/// is never opened. The transport loads the committed pair, because a server
/// that cannot serve TLS never binds.
async fn start(
    routes: Routes,
    drain_timeout: Option<Duration>,
) -> (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
    std::net::SocketAddr,
) {
    start_with_options(routes, drain_timeout, None, None).await
}

/// Starts a server with an optional cap on concurrent connections.
async fn start_with_cap(
    routes: Routes,
    drain_timeout: Option<Duration>,
    connection_cap: Option<usize>,
) -> (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
    std::net::SocketAddr,
) {
    start_with_options(routes, drain_timeout, connection_cap, None).await
}

/// Starts a server with the bounds that the caller chose.
///
/// A bound that the caller omits keeps the value that the constructor ships, so
/// a test that names no head deadline runs with the production value.
async fn start_with_options(
    routes: Routes,
    drain_timeout: Option<Duration>,
    connection_cap: Option<usize>,
    first_head_timeout: Option<Duration>,
) -> (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
    std::net::SocketAddr,
) {
    let config = config_with_keys(Path::new("unused-keys"), "es256-fixture", true);
    let mut server = Server::bind(&config, tls(), routes)
        .await
        .expect("the loopback address binds");
    if let Some(drain_timeout) = drain_timeout {
        server = server.with_drain_timeout(drain_timeout);
    }
    if let Some(cap) = connection_cap {
        server = server.with_connection_cap(cap);
    }
    if let Some(first_head_timeout) = first_head_timeout {
        server = server.with_first_head_timeout(first_head_timeout);
    }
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

#[tokio::test]
async fn the_health_route_answers_over_a_socket_and_the_server_stops() {
    let signer = Arc::new(StubSigner::working());
    let (stop, task, address) = start(routes(StubKeys::available(), &signer), None).await;

    let answered = get(address, "/healthz").await;
    assert_eq!(answered.status(), 200);
    assert_eq!(answered.protocol().as_str(), "h2");
    assert_eq!(
        answered.content_type(),
        Some("application/json"),
        "the answer carries the media type"
    );
    assert_eq!(answered.body(), b"{\"status\":\"ok\"}");

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

#[test]
fn a_document_that_selects_the_counting_source_without_the_opt_in_is_refused() {
    // The counting source is predictable, so Config::parse refuses it unless
    // server.accept_counter_entropy = true is also set.
    let error = parse_config_with_entropy(Some("counter"), false)
        .expect_err("the counting source needs the acknowledgement");
    assert!(
        error.to_string().contains("accept_counter_entropy"),
        "the refusal names the field: {error}"
    );

    // The same document composes when the operator acknowledges the source.
    let config = config_with_entropy(Some("counter"), true);
    assert!(
        persica_server::composition::Adapters::from_config(&config, epoch).is_ok(),
        "the acknowledged source composes"
    );

    // A document that names no source composes, and it serves the operating
    // system source.
    let config = config_with_entropy(None, false);
    assert!(persica_server::composition::Adapters::from_config(&config, epoch).is_ok());
}

#[tokio::test]
async fn the_key_routes_answer_over_a_socket_with_a_loaded_key_file() {
    let directory = TempDir::new("serving-keys");
    directory.write(
        "es256-fixture.pem",
        include_str!("../../../fixtures/keys/es256-fixture.pem"),
        0o600,
    );

    // The key is a copy of the committed fixture at mode 0600, and the
    // configuration does not accept a fixture key, so the load must be refused
    // by the thumbprint. The accepted copy differs only in the setting.
    let refused = config_with_keys(directory.path(), "es256-fixture", false);
    assert!(
        FileKeys::load(refused.keys()).is_err(),
        "the fixture is refused without the opt-in"
    );

    let config = config_with_keys(directory.path(), "es256-fixture", true);
    let keys = Arc::new(FileKeys::load(config.keys()).expect("the copy loads with the opt-in"));
    let directory_capability: Arc<dyn KeyDirectory> = keys.clone();
    let signer_capability: Arc<dyn Signer> = keys;
    let adapters = persica_server::composition::Adapters::from_config(
        &config,
        persica_server::composition::system_clock,
    )
    .expect("the configuration composes");
    let surface = Routes::new(&config, directory_capability, signer_capability, adapters)
        .await
        .expect("the loaded key set is published");

    let bound = Server::bind(&config, tls(), surface)
        .await
        .expect("the loopback address binds");
    let address = bound.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        bound
            .run(async move {
                let _ = stopped.await;
            })
            .await;
    });

    let answered = get(address, "/oauth2/jwks").await;
    assert_eq!(answered.status(), 200);
    assert_eq!(answered.protocol().as_str(), "h2");
    let document: serde_json::Value =
        serde_json::from_slice(answered.body()).expect("the key set is a JSON document");
    let entries = document["keys"]
        .as_array()
        .expect("the document carries a keys array");
    assert_eq!(entries.len(), 1, "exactly one key is published");
    assert_eq!(entries[0]["kid"].as_str(), Some("es256-fixture"));
    assert!(
        !entries[0].as_object().expect("an entry").contains_key("d"),
        "the document carries no private member"
    );

    let answered = get(address, "/readyz").await;
    assert_eq!(answered.status(), 200);
    assert_eq!(answered.body(), READY_BODY.as_bytes());

    // A path that the table does not hold answers 404 over the same transport.
    let answered = get(address, "/no-such-route").await;
    assert_eq!(answered.status(), 404);
    assert!(answered.body().is_empty(), "the body is empty");

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

/// Starts the binary from the committed sample on a port that the test chose.
///
/// The configuration is the committed sample with the listener and the issuer
/// moved to a port that the operating system chose, so the test runs on any
/// machine and beside another server. The key directory and the certificate
/// paths stay relative, because the process runs from the repository root.
fn spawn_sample() -> TestServer {
    let root = workspace_root();
    let sample = std::fs::read_to_string(root.join("config/example.toml"))
        .expect("the committed sample configuration");

    // The sample names the committed development credential, which this test
    // does not hold. It mints a verifier for the fixture principal and points
    // the configuration at a private copy, so the test exercises the startup
    // that the sample describes without depending on a file another crate owns.
    let verifier =
        carozo_crypto::hash_password(PASSWORD, SALT).expect("the fixture verifier mints");

    TestServer::builder().spawn_with_ephemeral_ports("serving-sample", 1, |dir, ports| {
        let port = ports[0];
        let verifier_path = dir.write("demo.phc", &format!("{verifier}\n"), 0o600);
        let document = sample
            .replace(
                "listen = \"127.0.0.1:8080\"",
                &format!("listen = \"127.0.0.1:{port}\""),
            )
            .replace("listen = \"127.0.0.1:8443\"", "listen = \"127.0.0.1:0\"")
            .replace(
                "issuer = \"https://127.0.0.1:8080\"",
                &format!("issuer = \"https://127.0.0.1:{port}\""),
            )
            .replace(
                "verifier = \"fixtures/credentials/demo.phc\"",
                &format!("verifier = \"{}\"", verifier_path.display()),
            );
        assert_ne!(
            document, sample,
            "the test rewrites the listener, the issuer, and the verifier"
        );
        document
    })
}

#[tokio::test]
async fn a_configuration_serves_both_well_known_paths() {
    let server = spawn_sample();
    let address = server.public_addr();
    let issuer = format!("https://127.0.0.1:{}", address.port());

    let oauth = get(address, "/.well-known/oauth-authorization-server").await;
    assert_eq!(oauth.status(), 200);
    assert_eq!(oauth.protocol().as_str(), "h2");
    assert!(oauth.is_json(), "the answer is a JSON document");

    let openid = get(address, "/.well-known/openid-configuration").await;
    assert_eq!(openid.status(), 200);
    assert_eq!(
        oauth.body(),
        openid.body(),
        "the two well-known paths serve one document"
    );

    let document: serde_json::Value =
        serde_json::from_slice(oauth.body()).expect("the body is a JSON document");
    assert_eq!(
        document["issuer"].as_str(),
        Some(issuer.as_str()),
        "the issuer member is the configured value"
    );

    // A server that the test started is still the process that answered, and
    // it is alive after the exchange. A foreign listener on the same port would
    // fail the wait above only if it did not exist, so this check states the
    // property that the exchange belongs to this child.
    assert!(
        server.is_running(),
        "the server is still running after it answered"
    );

    drop(server);
}

/// The startup record names the protocol and the transport that serve.
///
/// An operator reads one line at startup, so the line states what the socket
/// speaks rather than leaving it to the readme.
#[tokio::test]
async fn the_startup_record_names_the_protocol_and_the_transport() {
    let server = spawn_sample();
    let record = &server.info().raw_record;

    assert!(record.contains("\"alpn\":\"h2\""), "the record is {record}");
    assert!(
        record.contains("\"tls\":\"TLS1.3\""),
        "the record is {record}"
    );
    assert_eq!(server.info().alpn, "h2");
    assert_eq!(server.info().tls, "TLS1.3");

    drop(server);
}

#[cfg(unix)]
#[tokio::test]
async fn the_terminate_signal_stops_the_process_with_status_zero() {
    let server = spawn_sample();
    let status = server.shutdown_graceful(Duration::from_secs(10));
    assert_eq!(
        status.code(),
        Some(0),
        "a process that a signal stops exits with status zero"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn test_server_reports_addr_in_use_and_cleans_up_on_drop() {
    // 1. Verify Drop cleans up the child process and owned TempDir.
    let server = spawn_sample();
    let owned_dir = server
        .owned_dir()
        .expect("spawn_with_ephemeral_ports attaches an owned directory")
        .to_path_buf();
    let addr = server.public_addr();
    assert_eq!(server.public_url(), format!("https://{addr}"));
    assert_eq!(
        server.public_localhost_url(),
        format!("https://localhost:{}", addr.port())
    );
    assert!(server.pid() > 0);
    assert!(server.stdout_log().contains("\"listening\""));
    assert!(owned_dir.is_dir());
    drop(server);
    assert!(
        !owned_dir.exists(),
        "dropping TestServer must remove its owned temporary directory"
    );

    // 2. Verify try_spawn classifies a busy port as SpawnError::AddrInUse.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("bind busy loopback port");
    let busy_port = occupied.local_addr().expect("busy local addr").port();
    let root = workspace_root();
    let sample = std::fs::read_to_string(root.join("config/example.toml"))
        .expect("the committed sample configuration");
    let dir = TempDir::new("serving-addr-in-use");
    let verifier =
        carozo_crypto::hash_password(PASSWORD, SALT).expect("the fixture verifier mints");
    let verifier_path = dir.write("demo.phc", &format!("{verifier}\n"), 0o600);
    let document = sample
        .replace(
            "listen = \"127.0.0.1:8080\"",
            &format!("listen = \"127.0.0.1:{busy_port}\""),
        )
        .replace("listen = \"127.0.0.1:8443\"", "listen = \"127.0.0.1:0\"")
        .replace(
            "issuer = \"https://127.0.0.1:8080\"",
            &format!("issuer = \"https://127.0.0.1:{busy_port}\""),
        )
        .replace(
            "verifier = \"fixtures/credentials/demo.phc\"",
            &format!("verifier = \"{}\"", verifier_path.display()),
        );
    let config_path = dir.write("persica.toml", &document, 0o600);
    let error = TestServer::builder()
        .config(&config_path)
        .try_spawn()
        .err()
        .expect("spawning on an occupied port must fail");
    assert!(
        matches!(error, support::SpawnError::AddrInUse { .. }),
        "expected SpawnError::AddrInUse, got: {error}"
    );
    drop(occupied);
}

#[tokio::test]
async fn a_peer_that_never_finishes_its_handshake_cannot_hold_the_shutdown() {
    let signer = Arc::new(StubSigner::working());
    let (stop, task, address) = start(
        routes(StubKeys::available(), &signer),
        Some(Duration::from_millis(200)),
    )
    .await;

    // The peer opens the socket and sends nothing, so the connection sits in
    // the handshake when the operator asks for shutdown.
    let mut stream = TcpStream::connect(address)
        .await
        .expect("the bound port accepts a connection");

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("the drain deadline bounds the shutdown");
    joined.expect("the server task ended without a panic");

    // An aborted connection closes with a reset rather than an orderly end, so
    // the peer either reads nothing or observes the reset. Neither carries an
    // answer, which is the property that matters.
    let mut rest = Vec::new();
    match stream.read_to_end(&mut rest).await {
        Ok(read) => assert_eq!(read, 0, "the peer receives no answer: {rest:?}"),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(error) => panic!("the peer reads with an unexpected error: {error}"),
    }
}

#[tokio::test]
async fn a_token_body_above_the_limit_answers_413_with_no_body() {
    let signer = Arc::new(StubSigner::working());
    let (stop, task, address) = start(routes(StubKeys::available(), &signer), None).await;

    let (status, body) = request(
        address,
        Method::POST,
        "/oauth2/token",
        vec![b'a'; MAX_BODY_BYTES + 1],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(body.is_empty(), "the answer carries no body");

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

#[tokio::test]
async fn a_token_body_within_the_limit_answers_the_protocol_error() {
    let signer = Arc::new(StubSigner::working());
    let (stop, task, address) = start(routes(StubKeys::available(), &signer), None).await;

    let (status, body) = request(
        address,
        Method::POST,
        "/oauth2/token",
        b"grant_type=authorization_code&code=abc".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The body carries neither Authorization: Basic nor `client_id`, so client
    // authentication rejects the request with `invalid_request` before touching
    // the grant store.
    assert_eq!(body, b"{\"error\":\"invalid_request\"}");

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

#[tokio::test]
async fn a_connection_above_the_cap_is_closed_before_the_handshake() {
    let signer = Arc::new(StubSigner::working());
    let (stop, task, address) =
        start_with_cap(routes(StubKeys::available(), &signer), None, Some(1)).await;

    // The first connection is admitted and stays open between requests, so it
    // holds the only permit for as long as the test keeps it.
    let mut first = support::connect(address).await;
    let request = http::Request::builder()
        .method(Method::GET)
        .uri(format!("https://{address}/healthz"))
        .body(())
        .expect("the request builds");
    let (response, _) = first
        .send_request(request, true)
        .expect("the request is sent");
    let response = response.await.expect("the first connection is admitted");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the first connection is admitted"
    );

    // The second connection is refused before the handshake, so the client
    // reads a closed socket rather than a certificate.
    let error = handshake(address, &[b"h2"])
        .await
        .expect_err("the connection above the cap is closed");
    assert!(
        !error.to_string().is_empty(),
        "the client reports the closed socket"
    );

    drop(first);
    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

#[tokio::test]
async fn a_client_that_offers_only_http_1_1_fails_the_handshake() {
    let signer = Arc::new(StubSigner::working());
    let (stop, task, address) = start(routes(StubKeys::available(), &signer), None).await;

    let error = handshake(address, &[b"http/1.1"])
        .await
        .expect_err("the listener serves h2 and no other protocol");
    let rendered = error.to_string().to_ascii_lowercase();
    assert!(
        rendered.contains("noapplicationprotocol"),
        "the engine sends the fatal alert: {rendered}"
    );

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

/// Returns whether `haystack` carries a cleartext HTTP request or answer.
fn carries_http(haystack: &[u8]) -> bool {
    haystack.windows(5).any(|window| window == b"HTTP/")
}

#[tokio::test]
async fn a_cleartext_request_to_the_tls_port_receives_no_http_bytes() {
    let signer = Arc::new(StubSigner::working());
    let (stop, task, address) = start(routes(StubKeys::available(), &signer), None).await;

    let mut stream = TcpStream::connect(address)
        .await
        .expect("the bound port accepts a connection");
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n")
        .await
        .expect("the cleartext request reaches the server");

    let mut received = Vec::new();
    match stream.read_to_end(&mut received).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(error) => panic!("the peer reads with an unexpected error: {error}"),
    }
    assert!(
        !carries_http(&received),
        "the port answers no HTTP byte: {received:?}"
    );
    if let Some(&first) = received.first() {
        assert_eq!(
            first, 0x15,
            "the port answers one TLS alert rather than a status line: {received:?}"
        );
    }

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

#[tokio::test]
async fn a_client_that_completes_a_handshake_with_no_alpn_receives_no_http_bytes() {
    let signer = Arc::new(StubSigner::working());
    let (stop, task, address) = start(routes(StubKeys::available(), &signer), None).await;

    let mut stream = handshake(address, &[])
        .await
        .expect("the engine accepts a peer that offers no protocol");
    assert_eq!(
        stream.get_ref().1.alpn_protocol(),
        None,
        "the handshake negotiated no protocol"
    );

    // The listener closes the connection after the handshake, so the preface
    // reaches a closed socket and no answer follows. The listener sends no
    // close_notify either, so the read ends with the end of the stream or with
    // the error that a closed TLS stream produces, and both mean that the
    // listener wrote no application byte.
    let _ = stream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
    let mut received = Vec::new();
    let _ = stream.read_to_end(&mut received).await;
    assert!(
        received.is_empty(),
        "the listener writes no HTTP byte: {received:?}"
    );

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

/// Sends one request on an open connection and drains the answer.
async fn status_on(
    sender: &mut h2::client::SendRequest<bytes::Bytes>,
    address: std::net::SocketAddr,
    path: &str,
) -> StatusCode {
    let request = http::Request::builder()
        .method(Method::GET)
        .uri(format!("https://{address}{path}"))
        .body(())
        .expect("the request builds");
    let (response, _stream) = sender
        .send_request(request, true)
        .expect("the request is sent");
    let response = response.await.expect("the answer arrives");
    let status = response.status();
    let mut answer = response.into_body();
    while let Some(Ok(frame)) = answer.data().await {
        let _ = answer.flow_control().release_capacity(frame.len());
    }
    status
}

/// Writes the connection preface and a request head whose header block never
/// ends.
///
/// The HEADERS frame carries the END_STREAM flag and no END_HEADERS flag, and no
/// CONTINUATION frame follows it, so the peer holds an unfinished request head
/// while the transport reads nothing.
async fn send_incomplete_head(stream: &mut tokio_rustls::client::TlsStream<TcpStream>) {
    let mut frames = Vec::new();
    frames.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    // A SETTINGS frame with no settings, so the connection preface is complete.
    frames.extend_from_slice(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]);
    // A HEADERS frame on stream 1. The block holds three indexed fields and no
    // continuation follows it, so the head never completes.
    let block = [0x82_u8, 0x87, 0x84];
    let length = u8::try_from(block.len()).expect("the block fits one frame");
    frames.extend_from_slice(&[0, 0, length, 0x01, 0x01, 0, 0, 0, 1]);
    frames.extend_from_slice(&block);
    stream
        .write_all(&frames)
        .await
        .expect("the frames reach the server");
    stream.flush().await.expect("the frames are flushed");
}

/// Opens an HTTP/2 connection and returns the sender with the task that drives
/// the connection.
///
/// A test that asserts that the server closed the connection awaits the task,
/// which ends when the transport ends, so the property is observed rather than
/// inferred from a failed request.
async fn connect_with_task(
    address: std::net::SocketAddr,
) -> (
    h2::client::SendRequest<bytes::Bytes>,
    tokio::task::JoinHandle<Result<(), h2::Error>>,
) {
    let stream = handshake(address, &[b"h2"])
        .await
        .expect("the committed pair completes a handshake");
    let (sender, connection) = h2::client::handshake(stream)
        .await
        .expect("the HTTP/2 preface succeeds");
    let task = tokio::spawn(connection);
    (sender, task)
}

#[tokio::test]
async fn a_peer_that_sends_no_token_body_answers_408_within_the_body_deadline() {
    let signer = Arc::new(StubSigner::working());
    let surface = routes(StubKeys::available(), &signer).with_body_read_timeout(STALLED_DEADLINE);
    let (stop, task, address) = start(surface, None).await;

    let (mut sender, connection) = connect_with_task(address).await;
    let head = http::Request::builder()
        .method(Method::POST)
        .uri(format!("https://{address}/oauth2/token"))
        .header(
            http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .header(http::header::CONTENT_LENGTH, "64")
        .body(())
        .expect("the head builds");

    // The head ends and the body does not, because the caller never sends a data
    // frame. The send stream stays alive until the answer arrives, so the client
    // does not reset the request that the server is reading.
    let started = tokio::time::Instant::now();
    let (response, body_stream) = sender.send_request(head, false).expect("the head is sent");
    let response = tokio::time::timeout(STALLED_DEADLINE + SLACK, response)
        .await
        .expect("the answer arrives within the body deadline and the slack")
        .expect("the stream carries an answer");
    let elapsed = started.elapsed();

    assert_eq!(
        response.status(),
        StatusCode::REQUEST_TIMEOUT,
        "a body that does not arrive answers 408"
    );
    let mut received = response.into_body();
    let mut answer = Vec::new();
    while let Some(Ok(frame)) = received.data().await {
        let _ = received.flow_control().release_capacity(frame.len());
        answer.extend_from_slice(&frame);
    }
    assert!(answer.is_empty(), "the answer carries no body: {answer:?}");
    assert!(
        elapsed >= STALLED_DEADLINE,
        "the read waited for the deadline: {elapsed:?}"
    );
    assert!(
        elapsed < STALLED_DEADLINE + SLACK,
        "the read ended within the deadline and the slack: {elapsed:?}"
    );
    println!("the stalled body answered 408 after {elapsed:?}");

    // The route ends the connection, so the client task that drives it ends too.
    // The send stream stays alive across the wait, so the reset that dropping it
    // sends cannot explain the end of the connection.
    let _ = tokio::time::timeout(STALLED_DEADLINE + SLACK, connection)
        .await
        .expect("the connection closes within the body deadline and the slack");
    drop(body_stream);
    println!(
        "the stalled body closed its connection after {:?}",
        started.elapsed()
    );

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

#[tokio::test]
async fn a_peer_that_never_finishes_the_first_head_is_closed_within_the_head_deadline() {
    let signer = Arc::new(StubSigner::working());
    let (stop, task, address) = start_with_options(
        routes(StubKeys::available(), &signer),
        None,
        None,
        Some(STALLED_DEADLINE),
    )
    .await;

    let mut stalled = handshake(address, &[b"h2"])
        .await
        .expect("the committed pair completes a handshake");
    let started = tokio::time::Instant::now();
    send_incomplete_head(&mut stalled).await;

    // An unrelated connection answers while the stalled one holds its permit,
    // so the deadline bounds one connection and not the listener.
    let answered = get(address, "/healthz").await;
    assert_eq!(
        answered.status(),
        200,
        "a second connection answers at the same time"
    );

    let mut received = Vec::new();
    let read = tokio::time::timeout(STALLED_DEADLINE + SLACK, stalled.read_to_end(&mut received))
        .await
        .expect("the connection closes within the head deadline and the slack");
    let elapsed = started.elapsed();
    match read {
        // The peer reads the frames that the server wrote before the close, and
        // the read ends when the socket closes.
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(error) => panic!("the peer reads with an unexpected error: {error}"),
    }
    assert!(
        elapsed < STALLED_DEADLINE + SLACK,
        "the connection closed within the head deadline and the slack: {elapsed:?}"
    );
    println!(
        "the stalled head was closed after {elapsed:?} with {} bytes read",
        received.len()
    );

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

#[tokio::test]
async fn a_request_at_the_production_deadlines_answers() {
    let signer = Arc::new(StubSigner::working());
    // No deadline is shortened here, so the server runs with the values that the
    // constructors ship, and the timers must not interfere with a request that
    // arrives at once.
    let (stop, task, address) = start(routes(StubKeys::available(), &signer), None).await;

    let answered = get(address, "/healthz").await;
    assert_eq!(answered.status(), 200);
    assert_eq!(answered.protocol().as_str(), "h2");
    assert_eq!(answered.body(), b"{\"status\":\"ok\"}");

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

#[tokio::test]
async fn a_served_connection_outlives_the_first_head_deadline() {
    let signer = Arc::new(StubSigner::working());
    let (stop, task, address) = start_with_options(
        routes(StubKeys::available(), &signer),
        None,
        None,
        Some(STALLED_DEADLINE),
    )
    .await;

    let mut sender = support::connect(address).await;
    assert_eq!(
        status_on(&mut sender, address, "/healthz").await,
        StatusCode::OK,
        "the first request is served"
    );

    // Four deadlines pass on an idle connection. A live deadline would have
    // closed the connection, so the second answer proves that the head timer
    // disarmed when the first head arrived.
    tokio::time::sleep(STALLED_DEADLINE * 4).await;
    assert_eq!(
        status_on(&mut sender, address, "/oauth2/jwks").await,
        StatusCode::OK,
        "the connection outlives the first-head deadline"
    );

    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout");
    joined.expect("the server task ended without a panic");
}

#[tokio::test]
async fn completed_connection_tasks_are_reaped_before_shutdown() {
    let signer = Arc::new(StubSigner::working());
    let config = config_with_keys(Path::new("unused-keys"), "es256-fixture", true);
    let server = Server::bind(&config, tls(), routes(StubKeys::available(), &signer))
        .await
        .expect("the loopback address binds");
    let address = server.local_addr();
    let tracked = server.tracked_tasks();

    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server
            .run(async move {
                let _ = stopped.await;
            })
            .await;
    });

    for _ in 0..5 {
        let answered = get(address, "/healthz").await;
        assert_eq!(answered.status(), 200);
    }

    // Verify that JoinSet reaps completed connection tasks while the accept
    // loop is still running, before shutdown is triggered.
    tokio::time::timeout(Duration::from_secs(3), async {
        while tracked.count() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("completed connection tasks must be reaped before shutdown");

    stop.send(()).expect("the server is still running");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout")
        .expect("the server task ended without a panic");
}

#[tokio::test]
async fn an_idle_connection_closes_after_idle_timeout() {
    let signer = Arc::new(StubSigner::working());
    let config = config_with_keys(Path::new("unused-keys"), "es256-fixture", true);
    let server = Server::bind(&config, tls(), routes(StubKeys::available(), &signer))
        .await
        .expect("the loopback address binds")
        .with_idle_timeout(STALLED_DEADLINE);
    let address = server.local_addr();

    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server
            .run(async move {
                let _ = stopped.await;
            })
            .await;
    });

    let (mut sender, connection) = connect_with_task(address).await;
    // The server can finish the stream before the client drains the response.
    // Bracket that event with the request start and the end of the read.
    let sent = tokio::time::Instant::now();
    assert_eq!(
        status_on(&mut sender, address, "/healthz").await,
        StatusCode::OK
    );

    // Keep the sender alive so only the server initiates the close.
    let _ = tokio::time::timeout(STALLED_DEADLINE + SLACK, connection)
        .await
        .expect("idle connection closes within idle_timeout plus slack")
        .expect("the HTTP/2 connection task finishes without a panic");
    let elapsed = sent.elapsed();
    assert!(
        elapsed >= STALLED_DEADLINE,
        "connection closed too early after {elapsed:?}"
    );
    drop(sender);

    stop.send(()).expect("the server is still running");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout")
        .expect("the server task ended without a panic");
}

#[tokio::test]
async fn a_stalled_tls_handshake_cancels_immediately_on_graceful_shutdown() {
    let signer = Arc::new(StubSigner::working());
    let config = config_with_keys(Path::new("unused-keys"), "es256-fixture", true);
    // Keep the default 5-second drain timeout and 10-second handshake timeout.
    let server = Server::bind(&config, tls(), routes(StubKeys::available(), &signer))
        .await
        .expect("the loopback address binds");
    let address = server.local_addr();
    let tracked = server.tracked_tasks();

    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server
            .run(async move {
                let _ = stopped.await;
            })
            .await;
    });

    // Open a raw TCP socket and send a partial TLS record header so the server
    // task enters `acceptor.accept(stream)` and waits for the rest of ClientHello.
    let mut stalled = TcpStream::connect(address)
        .await
        .expect("the bound port accepts a connection");
    stalled
        .write_all(&[0x16, 0x03, 0x01, 0x00, 0x40])
        .await
        .expect("partial TLS header writes");

    tokio::time::timeout(Duration::from_secs(2), async {
        while tracked.count() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the server accepted the stalled TLS peer");

    // Graceful shutdown must cancel the in-progress TLS handshake immediately
    // rather than burning the 5-second drain timeout or 10-second handshake timeout.
    let started = tokio::time::Instant::now();
    stop.send(()).expect("the server is still running");
    let joined = tokio::time::timeout(Duration::from_millis(500), task)
        .await
        .expect("graceful shutdown cancels a stalled TLS handshake well within 500 ms");
    joined.expect("the server task ended without a panic");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "shutdown elapsed {:?}, expected under 500 ms",
        started.elapsed()
    );
    drop(stalled);
}

#[tokio::test]
async fn routes_new_fails_closed_when_active_key_is_absent_from_key_directory() {
    let signer = Arc::new(StubSigner::working());
    let config = config_with_keys(Path::new("unused-keys"), "missing-active-kid", false);
    let adapters = persica_server::composition::Adapters::from_config(&config, epoch)
        .expect("the configuration composes");
    let directory: Arc<dyn KeyDirectory> = StubKeys::available();
    let signer_cap: Arc<dyn Signer> = signer;
    let error = Routes::new(&config, directory, signer_cap, adapters)
        .await
        .expect_err("Routes::new must fail closed when active key is absent from the key set");
    assert!(
        error.to_string().contains("absent from the key set"),
        "unexpected error: {error}"
    );
}
