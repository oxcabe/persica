//! Async and blocking clients that exchange one request at a time over TLS 1.3
//! with ALPN `h2`.
//!
//! The checker needs the bytes that the server publishes and the status that it
//! answers. A full client crate would add a dependency tree for one request
//! shape, so this module completes the handshake with `rustls` and frames the
//! request with `h2` directly. [`send_async`] is the primary async entry point,
//! and [`send`] and [`get`] wrap it in a current-thread runtime for blocking
//! callers.
//!
//! [`send_async`] sends one [`Request`] inside an active Tokio runtime. [`send`]
//! drives [`send_async`] synchronously for callers without a runtime, and
//! [`get`] sends [`Request::get`] through [`send`]. All three functions enforce
//! the same transport and size bounds.
//!
//! # Security invariant
//!
//! [`get`] sends no credential and follows no redirect, so a response cannot
//! move the check to another origin. [`send`] carries exactly the method, the
//! headers, and the body that the caller built, and it follows no redirect in
//! the same way, so the caller alone decides what the exchange carries and the
//! next hop. The exchange is TLS 1.3 with `h2` as the only application
//! protocol, so a peer that cannot negotiate those reaches no document and
//! receives no request. The client trusts exactly the one certificate of the
//! file whose path the caller names and no system store, so an authority that
//! the caller did not name cannot authenticate a listener. The client reads at
//! most [`MAX_BODY_BYTES`] of any answer and sends at most
//! [`MAX_REQUEST_BODY_BYTES`] of any request, so a hostile peer cannot exhaust
//! the memory of the process that runs the check. It bounds the connection, the
//! handshake, the write, and the read with a timeout, so a peer that never
//! answers cannot stall the gate.

use std::fmt;
use std::fs::File;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use h2::client;
use http::Method;
use http::header::{HeaderName, HeaderValue};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream as AsyncTcpStream;
use tokio_rustls::TlsConnector;

use crate::url::Url;

/// The largest response body that the client reads, in bytes.
///
/// The value bounds the memory that one answer can claim. A discovery document
/// and a key set are far smaller, so a larger answer is a defect in the server
/// rather than a document that the check needs.
pub const MAX_BODY_BYTES: usize = 1_048_576;

/// The largest request body that the client sends, in bytes.
///
/// The value bounds the memory that one request can carry and the work that one
/// listener does. A form post, a code exchange, and a browser redirect are far
/// smaller, so a larger request is a defect in the caller rather than a value
/// that the check needs.
pub const MAX_REQUEST_BODY_BYTES: usize = 65_536;

/// The deadline for one connection, one handshake, and one read.
const TIMEOUT: Duration = Duration::from_secs(5);

/// The application protocol that the exchange must negotiate.
const ALPN_H2: &[u8] = b"h2";

/// The HTTP/1.1 application protocol identifier offered by refusal probes.
const ALPN_HTTP11: &[u8] = b"http/1.1";

/// The port that an `https` URL names when it names none.
const DEFAULT_HTTPS_PORT: u16 = 443;

/// The parts of one answer that the exchange produces.
///
/// The value is the status, the headers that the peer sent, and the body. The
/// alias keeps the signature of the exchange readable, and it names no
/// technology beyond the framing that this module implements.
type Answer = (u16, Vec<(HeaderName, String)>, Vec<u8>);

/// The application protocol that one exchange used.
///
/// # Security invariant
///
/// The only value is [`Protocol::H2`], which the client reports after the peer
/// negotiated `h2` with ALPN, so a caller that compares the value with
/// [`Protocol::H2`] states the one framing that this client reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// HTTP/2 on a TLS 1.3 connection, negotiated as `h2` with ALPN.
    H2,
}

impl Protocol {
    /// Returns the identifier that the protocol carries on the wire.
    ///
    /// # Security invariant
    ///
    /// The value is a constant of this module, so a report prints a fixed
    /// string and never a received byte.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::H2 => "h2",
        }
    }
}

/// Why one request produced no response.
///
/// # Security invariant
///
/// The value carries a description of the transport or the framing and no part
/// of a response body, so a message cannot echo a received value into a report.
/// The variant names the step that failed, so a caller distinguishes a refused
/// trust anchor from a refused certificate and from a refused protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The URL is refused before an address resolves.
    Url(&'static str),
    /// The trusted certificate is absent, cannot be read, holds a number of
    /// certificates other than one, or cannot configure a client.
    Trust(String),
    /// The connection or the exchange below the protocol failed.
    Transport(String),
    /// The peer presented a certificate that the trusted certificate does not
    /// vouch for, or a certificate that fails verification.
    Certificate(String),
    /// The peer negotiated no application protocol, or another protocol than
    /// `h2`.
    Protocol(String),
    /// The answer broke the HTTP/2 framing or one of the bounds of this module.
    Framing(String),
}

impl FetchError {
    /// Returns the description that a report prints.
    ///
    /// # Security invariant
    ///
    /// The value names the step that failed and carries no part of a response.
    #[must_use]
    pub fn detail(&self) -> &str {
        match self {
            FetchError::Url(detail) => detail,
            FetchError::Trust(detail)
            | FetchError::Transport(detail)
            | FetchError::Certificate(detail)
            | FetchError::Protocol(detail)
            | FetchError::Framing(detail) => detail,
        }
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.detail())
    }
}

impl std::error::Error for FetchError {}

/// One HTTP answer, reduced to the fields that the checker reads.
///
/// # Security invariant
///
/// The body is whatever the peer sent, up to [`MAX_BODY_BYTES`]. A caller that
/// parses it treats it as untrusted input, and the checker never prints it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code of the answer.
    status: u16,
    /// The media type of the answer, when it carries one.
    content_type: Option<String>,
    /// The headers of the answer, as the framing holds them.
    headers: Vec<(HeaderName, String)>,
    /// The body of the answer.
    body: Vec<u8>,
    /// The protocol that the exchange used.
    protocol: Protocol,
}

impl Response {
    /// Returns the status code of the answer.
    ///
    /// # Security invariant
    ///
    /// The value is the three-digit code that the peer sent, so a caller that
    /// compares it with 200 states which answer it requires.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Returns the media type of the answer, when it carries one.
    ///
    /// # Security invariant
    ///
    /// The value is the header value with surrounding whitespace removed and
    /// the parameters preserved, so a caller compares the media type alone.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// Returns a header of the answer.
    ///
    /// # Security invariant
    ///
    /// The value is the first value that the answer holds for the name, and it
    /// is `None` when the answer carries no such header or carries one whose
    /// bytes are not visible ASCII. A caller that parses the value treats it as
    /// untrusted input.
    #[must_use]
    pub fn header(&self, name: &HeaderName) -> Option<&str> {
        self.headers
            .iter()
            .find(|(held, _)| held == name)
            .map(|(_, value)| value.as_str())
    }

    /// Returns every value that the answer holds for one header name.
    ///
    /// A response that answers two `Set-Cookie` headers is the reason that the
    /// accessor exists: [`Response::header`] reads the first value and the
    /// checker needs both cookies.
    ///
    /// # Security invariant
    ///
    /// Each value is a header that the peer sent and that the framing read as
    /// visible ASCII, so a caller that parses one treats it as untrusted input.
    /// The order is the order in which the answer carried the values.
    pub fn header_values<'a>(&'a self, name: &HeaderName) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(held, _)| held == name)
            .map(|(_, value)| value.as_str())
    }

    /// Returns the body of the answer.
    ///
    /// # Security invariant
    ///
    /// The value is at most [`MAX_BODY_BYTES`], because the reader refused a
    /// larger answer rather than truncating it.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Returns the protocol that the exchange used.
    ///
    /// # Security invariant
    ///
    /// The value is [`Protocol::H2`] only when the peer negotiated `h2` with
    /// ALPN, so a caller that requires HTTP/2 states the requirement and a peer
    /// that negotiated another protocol reaches no document.
    #[must_use]
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Reports whether the answer carries a JSON media type.
    ///
    /// # Security invariant
    ///
    /// The comparison ignores the case of the media type and drops the
    /// parameters, so `application/json; charset=utf-8` is JSON. It does not
    /// accept a media type that merely starts with the JSON type, such as
    /// `application/jsonp`.
    #[must_use]
    pub fn is_json(&self) -> bool {
        self.content_type.as_deref().is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
        })
    }
}

/// One request that a caller builds.
///
/// The value carries the method, the headers, and the body of one exchange. It
/// carries no URL, because the URL and the trust anchor travel as arguments to
/// [`send`], so a caller cannot reuse one request against another origin by
/// accident.
///
/// # Security invariant
///
/// Every header is an [`http::HeaderValue`], which the standard type validates
/// when it is built, so a caller cannot place a line break in a header and
/// cannot split the request. The body is an owned byte string, and [`send`]
/// refuses one longer than [`MAX_REQUEST_BODY_BYTES`] before it resolves an
/// address, so a caller cannot make the client copy an unbounded value or hold
/// a connection while it does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The method of the request.
    method: Method,
    /// The headers of the request, in the order that the caller added them.
    headers: Vec<(HeaderName, HeaderValue)>,
    /// The body of the request.
    body: Vec<u8>,
}

impl Request {
    /// Creates a request with the given method, no header, and no body.
    ///
    /// # Security invariant
    ///
    /// The request carries no credential and no body, so a caller that adds
    /// neither sends a request that names only its method and its URL.
    #[must_use]
    pub fn new(method: Method) -> Request {
        Request {
            method,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Creates the `GET` request that [`get`] sends.
    ///
    /// # Security invariant
    ///
    /// The request carries one header, which asks for JSON, and no body. The
    /// value is the request that the checker sends, so a caller that compares a
    /// [`Response`] with the checker's answer compares one exchange.
    #[must_use]
    pub fn get() -> Request {
        Request::new(Method::GET).with_header(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        )
    }

    /// Adds one header to the request.
    ///
    /// # Security invariant
    ///
    /// The value is a [`HeaderValue`], so the framing cannot split it across
    /// two lines. A repeated name is sent twice, in the order that the caller
    /// added it, so a caller that adds one name twice sends two values rather
    /// than silently replacing the first.
    #[must_use]
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Request {
        self.headers.push((name, value));
        self
    }

    /// Sets the body of the request.
    ///
    /// # Security invariant
    ///
    /// The body is owned, so a caller cannot change it after [`send`] received
    /// the request. [`send`] refuses a body that is longer than
    /// [`MAX_REQUEST_BODY_BYTES`] before it reaches the network.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Request {
        self.body = body.into();
        self
    }

    /// Returns the method of the request.
    #[must_use]
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// Returns the body of the request.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

/// Fetches one URL with a `GET` request over TLS 1.3.
///
/// The function sends [`Request::get`], so it carries the same method, the same
/// header, and the same bounds on every call.
///
/// # Security invariant
///
/// The function refuses a URL that is not absolute, that carries a fragment, or
/// that does not use `https`. An `https` URL requires one trust path, because
/// the client trusts exactly the certificate in that file and no system store.
/// The exchange negotiates `h2` and no other application protocol. The function
/// reads at most [`MAX_BODY_BYTES`] and returns the status and the body that the
/// peer sent, whatever the status, so a caller decides which status is defined.
///
/// # Error Conditions
///
/// Returns [`FetchError`] when the URL is refused, when the trust path is absent
/// or unreadable, when no address resolves, when the connection, the handshake,
/// or the read times out, when the peer negotiates a protocol other than `h2`,
/// when the certificate fails verification, or when the HTTP/2 framing fails or
/// exceeds [`MAX_BODY_BYTES`].
pub fn get(url: &str, trust: Option<&Path>) -> Result<Response, FetchError> {
    send(url, trust, &Request::get())
}

/// Sends one request to one URL over TLS 1.3 with ALPN `h2` asynchronously.
///
/// This function is the primary transport implementation for [`send`] and
/// [`get`]. It follows no redirect, so a caller that drives an authorization
/// flow reads the redirect that the server answers rather than fetching the
/// target document.
///
/// # Security Invariant
///
/// This function refuses a URL that is not absolute, that carries a fragment,
/// or that does not use `https`, and it refuses a request whose body is longer
/// than [`MAX_REQUEST_BODY_BYTES`] before resolving an address. The exchange
/// negotiates `h2` and no other application protocol, trusts only the one
/// certificate in the file that the caller names, reads at most
/// [`MAX_BODY_BYTES`], and follows no redirect.
///
/// # Error Conditions
///
/// Returns [`FetchError`] when the URL is refused, when the request cannot be
/// built, when the body is larger than [`MAX_REQUEST_BODY_BYTES`], when the
/// trust path is absent or unreadable, when no address resolves, when the
/// connection, the handshake, the write, or the read times out, when the peer
/// negotiates a protocol other than `h2`, when the certificate fails
/// verification, or when the HTTP/2 framing fails or exceeds [`MAX_BODY_BYTES`].
pub async fn send_async(
    url: &str,
    trust: Option<&Path>,
    request: &Request,
) -> Result<Response, FetchError> {
    if request.body.len() > MAX_REQUEST_BODY_BYTES {
        return Err(FetchError::Framing(
            "the request body is larger than the client sends".to_owned(),
        ));
    }
    let (target, port, name) = parse_https_target(url)?;
    let Some(anchor) = trust else {
        return Err(FetchError::Trust(
            "an https URL requires the path of the certificate to trust".to_owned(),
        ));
    };
    let (status, headers, body) = exchange_async(&target, port, name, anchor, request).await?;
    let content_type = headers
        .iter()
        .find(|(name, _)| *name == http::header::CONTENT_TYPE)
        .map(|(_, value)| value.clone());
    Ok(Response {
        status,
        content_type,
        headers,
        body,
        protocol: Protocol::H2,
    })
}

/// Sends one request to one URL over TLS 1.3 with ALPN `h2`.
///
/// This blocking wrapper starts a current-thread runtime and delegates the
/// exchange to [`send_async`]. It follows no redirect, so a caller that drives
/// the authorization flow reads the redirect that the server answers rather
/// than the document at its target.
///
/// # Security Invariant
///
/// This function enforces every validation and transport invariant of
/// [`send_async`].
///
/// # Error Conditions
///
/// Returns [`FetchError`] when the local runtime cannot start or when
/// [`send_async`] returns an error.
pub fn send(url: &str, trust: Option<&Path>, request: &Request) -> Result<Response, FetchError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| FetchError::Transport(format!("the runtime cannot start: {error}")))?;
    runtime.block_on(send_async(url, trust, request))
}

/// Verifies asynchronously that a TLS 1.3 listener refuses an HTTP/1.1 ALPN
/// offer.
///
/// The probe validates the `https` URL and the trust anchor, establishes a TCP
/// connection within the module timeout, and initiates a TLS 1.3 handshake that
/// offers only `http/1.1` as its application protocol. The check passes only
/// when the peer rejects the handshake with `no_application_protocol` or closes
/// the connection during negotiation.
///
/// # Security Invariant
///
/// This function trusts only the certificate file that `trust` names and sends
/// no HTTP request bytes. A listener that accepts `http/1.1` fails the check
/// with [`FetchError::Protocol`], and an unreachable listener fails with
/// [`FetchError::Transport`] so a down server never masquerades as a protocol
/// refusal.
///
/// # Error Conditions
///
/// Returns [`FetchError::Url`] when `url` is not a valid absolute `https` URL,
/// [`FetchError::Trust`] when the trust anchor cannot be loaded,
/// [`FetchError::Transport`] when DNS resolution, TCP connection, or the TLS
/// handshake fails for another transport reason, [`FetchError::Certificate`]
/// when server certificate verification fails, and [`FetchError::Protocol`]
/// when the TLS handshake succeeds.
pub async fn assert_http1_refused_async(url: &str, trust: &Path) -> Result<(), FetchError> {
    let (target, port, name) = parse_https_target(url)?;
    let config = client_config_with_alpn(trust, &[ALPN_HTTP11])?;
    let stream = connect_tcp_async(target.host(), port).await?;
    let connector = TlsConnector::from(Arc::new(config));
    match tokio::time::timeout(TIMEOUT, connector.connect(name, stream)).await {
        Ok(Ok(_)) => Err(FetchError::Protocol(
            "the peer accepted a TLS handshake offering only http/1.1".to_owned(),
        )),
        Ok(Err(error)) => classify_http1_refusal(error),
        Err(_) => Err(FetchError::Transport(
            "the handshake passed the deadline".to_owned(),
        )),
    }
}

/// Verifies synchronously that a TLS 1.3 listener refuses an HTTP/1.1 ALPN
/// offer.
///
/// This blocking wrapper starts a current-thread runtime and delegates to
/// [`assert_http1_refused_async`].
///
/// # Security Invariant
///
/// This function enforces every validation and transport invariant of
/// [`assert_http1_refused_async`].
///
/// # Error Conditions
///
/// Returns [`FetchError`] when the local runtime cannot start or when
/// [`assert_http1_refused_async`] returns an error.
pub fn assert_http1_refused(url: &str, trust: &Path) -> Result<(), FetchError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| FetchError::Transport(format!("the runtime cannot start: {error}")))?;
    runtime.block_on(assert_http1_refused_async(url, trust))
}

/// Parses and validates an absolute `https` URL, its port, and its TLS server
/// name.
///
/// # Security Invariant
///
/// Refuses non-`https` schemes, fragments, non-numeric ports, and invalid TLS
/// server names before any network resolution occurs.
fn parse_https_target(url: &str) -> Result<(Url<'_>, u16, ServerName<'static>), FetchError> {
    let target = Url::parse(url).ok_or(FetchError::Url("the URL is not absolute"))?;
    if target.has_fragment() {
        return Err(FetchError::Url(
            "the URL carries a fragment, which never travels on the wire",
        ));
    }
    if !target.scheme().eq_ignore_ascii_case("https") {
        return Err(FetchError::Url(
            "the client speaks TLS only, so the URL uses https",
        ));
    }
    let port = match target.port() {
        Some(value) => value
            .parse::<u16>()
            .map_err(|_| FetchError::Url("the port is not a number"))?,
        None => DEFAULT_HTTPS_PORT,
    };
    let name = ServerName::try_from(target.host().to_owned())
        .map_err(|_| FetchError::Url("the host is neither a DNS name nor an address"))?;
    Ok((target, port, name))
}

/// Resolves `host` and connects to the first reachable address within
/// [`TIMEOUT`].
///
/// # Security Invariant
///
/// Bounds every TCP connection attempt with [`TIMEOUT`] so an unresponsive
/// peer cannot stall the caller.
async fn connect_tcp_async(host: &str, port: u16) -> Result<AsyncTcpStream, FetchError> {
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| FetchError::Transport(format!("the host does not resolve: {error}")))?
        .collect();
    if addresses.is_empty() {
        return Err(FetchError::Transport(
            "the host resolved to no address".to_owned(),
        ));
    }
    let mut last_error = None;
    for address in addresses {
        match tokio::time::timeout(TIMEOUT, AsyncTcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last_error = Some(error.to_string()),
            Err(_) => {
                last_error = Some("the connection passed the deadline".to_owned());
            }
        }
    }
    Err(FetchError::Transport(match last_error {
        Some(error) => format!("the connection failed: {error}"),
        None => "the host resolved to no address".to_owned(),
    }))
}

/// Exchanges one request over TLS 1.3 with ALPN `h2`, framed as HTTP/2.
///
/// # Security Invariant
///
/// The client configures only the trust anchor of the given file and no system
/// store, offers `h2` and no other application protocol, and refuses an answer
/// whose negotiated protocol is another one. The exchange therefore reaches a
/// document only from a listener that presents the named certificate and speaks
/// HTTP/2. The request carries the method, the headers, and the body that the
/// caller built, and the client follows no redirect.
///
/// # Error Conditions
///
/// Returns [`FetchError`] when the trust file cannot be read, when it holds a
/// number of certificates other than one, when no address resolves, when the
/// connection, the handshake, or the exchange times out, when the certificate
/// fails verification, when the negotiated protocol is not `h2`, or when the
/// HTTP/2 framing fails or exceeds [`MAX_BODY_BYTES`].
async fn exchange_async(
    target: &Url<'_>,
    port: u16,
    name: ServerName<'static>,
    trust: &Path,
    request: &Request,
) -> Result<Answer, FetchError> {
    let config = client_config_with_alpn(trust, &[ALPN_H2])?;
    let authority = format!(
        "https://{}{}",
        target.host_header(),
        target.request_target()
    );
    let stream = connect_tcp_async(target.host(), port).await?;
    let connector = TlsConnector::from(Arc::new(config));
    exchange_over_tls(stream, &connector, name, authority, request).await
}

/// Completes the handshake and one HTTP/2 exchange on an open socket.
///
/// # Security invariant
///
/// The function checks the negotiated protocol before it sends a byte of the
/// HTTP/2 preface, so a listener that selects another protocol receives no
/// request. It reports the protocol that the handshake negotiated on the
/// response rather than assuming `h2`. The request carries exactly the method,
/// the headers, and the body that the caller built, and the function follows no
/// redirect, so the caller reads the status and the headers that the peer sent
/// and decides what the next hop is.
///
/// # Errors
///
/// Returns [`FetchError`] when the handshake fails, when the certificate is
/// refused, when the negotiated protocol is not `h2`, when the preface or the
/// request fails, when the body fails to send, or when the answer exceeds
/// [`MAX_BODY_BYTES`].
async fn exchange_over_tls(
    stream: AsyncTcpStream,
    connector: &TlsConnector,
    name: ServerName<'static>,
    authority: String,
    request: &Request,
) -> Result<Answer, FetchError> {
    let tls = tokio::time::timeout(TIMEOUT, connector.connect(name, stream))
        .await
        .map_err(|_| FetchError::Transport("the handshake passed the deadline".to_owned()))?
        .map_err(classify_handshake)?;
    // The peer must negotiate `h2` before the client sends the preface.
    negotiate(tls.get_ref().1.alpn_protocol())?;
    let (mut send, connection) = tokio::time::timeout(TIMEOUT, client::handshake(tls))
        .await
        .map_err(|_| FetchError::Transport("the preface passed the deadline".to_owned()))?
        .map_err(|error| FetchError::Framing(format!("the HTTP/2 preface failed: {error}")))?;
    let _driver = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let mut builder = http::Request::builder()
        .method(request.method.clone())
        .uri(authority);
    for (name, value) in &request.headers {
        builder = builder.header(name, value);
    }
    let framed = builder
        .body(())
        .map_err(|_| FetchError::Url("the request cannot be built"))?;
    let finished = request.body.is_empty();
    let (response, mut stream) = send
        .send_request(framed, finished)
        .map_err(|error| FetchError::Framing(format!("the request cannot be sent: {error}")))?;
    if !finished {
        // The framing takes an owned buffer, so the body is copied once rather
        // than borrowed from the request.
        stream
            .send_data(request.body.clone().into(), true)
            .map_err(|error| {
                FetchError::Framing(format!("the request body cannot be sent: {error}"))
            })?;
    }
    let response = tokio::time::timeout(TIMEOUT, response)
        .await
        .map_err(|_| FetchError::Transport("the answer passed the deadline".to_owned()))?
        .map_err(|error| FetchError::Framing(format!("the answer failed: {error}")))?;
    let status = response.status().as_u16();
    let headers: Vec<(HeaderName, String)> = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.clone(), value.to_owned()))
        })
        .collect();
    let mut body = Vec::new();
    let mut stream = response.into_body();
    loop {
        let frame = tokio::time::timeout(TIMEOUT, stream.data())
            .await
            .map_err(|_| FetchError::Transport("the body passed the deadline".to_owned()))?;
        let Some(frame) = frame else {
            break;
        };
        let frame =
            frame.map_err(|error| FetchError::Framing(format!("a body frame failed: {error}")))?;
        body_length(body.len(), frame.len())?;
        body.extend_from_slice(&frame);
        let _ = stream.flow_control().release_capacity(frame.len());
    }
    Ok((status, headers, body))
}

/// Aborts a spawned HTTP/2 connection driver when one exchange completes.
///
/// # Security Invariant
///
/// Aborting the driver on drop closes the underlying TLS socket as soon as the
/// exchange finishes or fails, so async callers on a shared runtime never leak
/// idle tasks or open connections.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Returns the length that the body reaches when one more frame arrives.
///
/// # Security invariant
///
/// The sum is a checked addition, so a frame length near the width of `usize`
/// is refused rather than wrapped into a total below the limit. A total above
/// [`MAX_BODY_BYTES`] is refused rather than truncated, so the client never
/// holds a body larger than the limit and never parses a prefix of a document.
///
/// # Errors
///
/// Returns [`FetchError::Framing`] when the total passes [`MAX_BODY_BYTES`] or
/// when the addition leaves the width of `usize`.
fn body_length(current: usize, incoming: usize) -> Result<usize, FetchError> {
    let total = current.checked_add(incoming).ok_or_else(|| {
        FetchError::Framing("the answer is larger than the client reads".to_owned())
    })?;
    if total > MAX_BODY_BYTES {
        return Err(FetchError::Framing(
            "the answer is larger than the client reads".to_owned(),
        ));
    }
    Ok(total)
}

/// Reports the protocol that the handshake negotiated.
///
/// # Security invariant
///
/// The only accepted value is `h2`. An absent selection and every other
/// selection are refused, because a listener that negotiated another protocol
/// would make the checker read a framing that it does not parse. The error
/// names no received byte, so a peer cannot echo text into a report.
///
/// # Errors
///
/// Returns [`FetchError::Protocol`] when the peer negotiated no protocol or a
/// protocol other than `h2`.
fn negotiate(negotiated: Option<&[u8]>) -> Result<Protocol, FetchError> {
    match negotiated {
        Some(value) if value == ALPN_H2 => Ok(Protocol::H2),
        Some(_) => Err(FetchError::Protocol(
            "the peer negotiated a protocol other than h2".to_owned(),
        )),
        None => Err(FetchError::Protocol(
            "the peer negotiated no application protocol".to_owned(),
        )),
    }
}

/// Builds the client configuration for one exchange with an explicit ALPN list.
///
/// # Security invariant
///
/// The trust anchor is exactly the certificate of the given file, so the client
/// reaches no system store and trusts no authority that the caller did not
/// name. The provider is `persica-tls`, the only protocol version is TLS 1.3,
/// and the offered application protocols match `alpn` verbatim.
///
/// # Errors
///
/// Returns [`FetchError::Trust`] when the file cannot be read, holds a number of
/// certificates other than one, or leaves the provider without a protocol
/// version.
fn client_config_with_alpn(trust: &Path, alpn: &[&[u8]]) -> Result<ClientConfig, FetchError> {
    let roots = trust_store(trust)?;
    let provider = Arc::new(persica_tls::provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| FetchError::Trust(format!("the protocol versions are refused: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    Ok(config)
}

/// Reads the one trust anchor from one PEM file.
///
/// # Security invariant
///
/// The store holds the one certificate of the file and nothing else, so the
/// client trusts no authority beyond the one that the caller named and reaches
/// no system store. A file that holds no certificate is refused rather than
/// treated as an empty store, because an empty store fails every exchange with
/// a message that names the wrong cause. A file that holds a second certificate
/// is refused rather than widened into a bundle, so a listener that the
/// operator did not name cannot authenticate itself.
///
/// # Errors
///
/// Returns [`FetchError::Trust`] when the file cannot be opened, when a block is
/// malformed, when a certificate is refused as a trust anchor, when the file
/// holds no certificate, or when it holds more than one.
fn trust_store(trust: &Path) -> Result<RootCertStore, FetchError> {
    let file = File::open(trust).map_err(|error| {
        FetchError::Trust(format!(
            "the trusted certificate {} cannot be opened: {error}",
            trust.display()
        ))
    })?;
    let mut roots = RootCertStore::empty();
    let mut count = 0;
    for certificate in CertificateDer::pem_reader_iter(file) {
        let certificate = certificate.map_err(|error| {
            FetchError::Trust(format!("the trusted certificate cannot be read: {error}"))
        })?;
        roots.add(certificate).map_err(|error| {
            FetchError::Trust(format!("the trusted certificate is refused: {error}"))
        })?;
        count += 1;
        if count > 1 {
            return Err(FetchError::Trust(format!(
                "{} holds more than one certificate, and the client trusts exactly one",
                trust.display()
            )));
        }
    }
    if count == 0 {
        return Err(FetchError::Trust(format!(
            "{} holds no certificate",
            trust.display()
        )));
    }
    Ok(roots)
}

/// Classifies a failed TLS handshake.
///
/// # Security invariant
///
/// A failure that names an invalid certificate becomes
/// [`FetchError::Certificate`], so a caller reports a refused certificate
/// rather than a generic transport fault. The description is the message of
/// the library, so it carries no received text.
fn classify_handshake(error: std::io::Error) -> FetchError {
    let Some(inner) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    else {
        return FetchError::Transport(format!("the handshake failed: {error}"));
    };
    if matches!(inner, rustls::Error::InvalidCertificate(_)) {
        return FetchError::Certificate(format!("the certificate is refused: {inner}"));
    }
    FetchError::Transport(format!("the handshake failed: {inner}"))
}

/// Classifies a failed TLS handshake during an HTTP/1.1 refusal probe.
///
/// # Security Invariant
///
/// Certificate failures remain [`FetchError::Certificate`] so an untrusted
/// certificate cannot masquerade as an ALPN refusal. Only an explicit
/// `no_application_protocol` alert or an abrupt socket closure during
/// negotiation satisfies the refusal assertion.
fn classify_http1_refusal(error: std::io::Error) -> Result<(), FetchError> {
    if let Some(inner) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return match inner {
            rustls::Error::InvalidCertificate(_) => Err(FetchError::Certificate(format!(
                "the certificate is refused: {inner}"
            ))),
            rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol) => Ok(()),
            _ => Err(FetchError::Transport(format!(
                "the handshake failed: {inner}"
            ))),
        };
    }
    if matches!(
        error.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
    ) {
        return Ok(());
    }
    Err(FetchError::Transport(format!(
        "the handshake failed: {error}"
    )))
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;
    use tokio_rustls::TlsAcceptor;

    use super::{
        ALPN_H2, FetchError, HeaderName, HeaderValue, MAX_BODY_BYTES, MAX_REQUEST_BODY_BYTES,
        Method, Protocol, Request, assert_http1_refused, assert_http1_refused_async, body_length,
        client_config_with_alpn, get, negotiate, send, send_async, trust_store,
    };

    /// The development certificate that the repository commits.
    const CERTIFICATE_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/tls/dev-certificate.pem"
    );

    /// The development key that the repository commits, which is not a
    /// certificate.
    const KEY_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/tls/dev-key.pem"
    );

    /// An instant inside the validity of the committed certificate.
    ///
    /// The value is 2030-01-01T00:00:00Z. A fixed instant keeps a verification
    /// test independent of the clock of the host that runs it.
    const INSIDE_VALIDITY: u64 = 1_893_456_000;

    #[test]
    fn accepts_h2_as_the_only_negotiated_protocol() {
        assert_eq!(negotiate(Some(b"h2")), Ok(Protocol::H2));
        assert!(matches!(
            negotiate(Some(b"h3")),
            Err(FetchError::Protocol(_))
        ));
        assert!(matches!(
            negotiate(Some(b"http/1.1")),
            Err(FetchError::Protocol(_))
        ));
        assert!(
            matches!(negotiate(None), Err(FetchError::Protocol(_))),
            "a peer that negotiates no protocol reaches no document"
        );
    }

    #[test]
    fn refuses_every_url_that_is_not_https() {
        let certificate = Path::new(CERTIFICATE_PATH);
        for url in [
            "http://127.0.0.1:8080/",
            "ftp://127.0.0.1:21/",
            "/oauth2/jwks",
            "https://127.0.0.1:8080/#fragment",
            "https://127.0.0.1:80x/",
            "https://127.0.0.1:70000/",
        ] {
            let error: FetchError = get(url, Some(certificate))
                .expect_err("a URL that is not an absolute https URL is refused");
            assert!(
                matches!(error, FetchError::Url(_)),
                "the URL {url} is refused before a connection: {error}"
            );
        }
    }

    #[test]
    fn requires_one_trust_path() {
        let error =
            get("https://127.0.0.1:8443/", None).expect_err("an https URL requires a trust path");
        assert!(matches!(error, FetchError::Trust(_)), "{error}");

        let error = get(
            "https://127.0.0.1:8443/",
            Some(Path::new("/nonexistent/dev-certificate.pem")),
        )
        .expect_err("a trust path that cannot be read is refused");
        assert!(matches!(error, FetchError::Trust(_)), "{error}");
    }

    #[test]
    fn reports_a_refused_connection_on_an_https_url() {
        let port = unused_port();
        let error = get(
            &format!("https://127.0.0.1:{port}/"),
            Some(Path::new(CERTIFICATE_PATH)),
        )
        .expect_err("no listener accepts the connection");
        assert!(matches!(error, FetchError::Transport(_)), "{error}");
    }

    #[test]
    fn refuses_a_trust_file_that_holds_no_certificate() {
        let error =
            trust_store(Path::new(KEY_PATH)).expect_err("the key file holds no certificate");
        assert!(matches!(error, FetchError::Trust(_)), "{error}");
        assert!(!error.detail().is_empty());
    }

    #[test]
    fn refuses_a_trust_file_that_holds_two_certificates() {
        let certificate =
            fs::read_to_string(CERTIFICATE_PATH).expect("the certificate is readable");
        let path = temporary_file(
            "two-certificates.pem",
            &format!("{certificate}{certificate}"),
        );
        let error = trust_store(&path).expect_err("a bundle of two certificates is refused");
        let _ = fs::remove_file(&path);
        assert!(matches!(error, FetchError::Trust(_)), "{error}");
        assert!(
            error.detail().contains("exactly one"),
            "the refusal states the rule: {error}"
        );
    }

    #[test]
    fn trusts_the_certificate_whose_path_it_is_given() {
        let roots = trust_store(Path::new(CERTIFICATE_PATH)).expect("the certificate is an anchor");
        assert_eq!(
            roots.len(),
            1,
            "the file holds one certificate, so the store holds one anchor"
        );
        let config = client_config_with_alpn(Path::new(CERTIFICATE_PATH), &[ALPN_H2])
            .expect("the config is built");
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec()],
            "the client offers h2 and no other protocol"
        );
    }

    // A frame length near the width of `usize` after a non-empty body makes the
    // sum exceed the width. Without a checked addition the guard wraps to a
    // small total and the reader copies an unbounded body into memory, so the
    // frame must be refused at the size check.
    #[test]
    fn refuses_a_frame_that_the_body_limit_cannot_absorb() {
        assert_eq!(body_length(0, MAX_BODY_BYTES), Ok(MAX_BODY_BYTES));
        let error = body_length(MAX_BODY_BYTES, 1).expect_err("a frame past the limit is refused");
        assert!(
            error.detail().contains("larger than the client reads"),
            "the bound refuses the frame rather than truncating it: {error}"
        );
        let error = body_length(2, usize::MAX - 1).expect_err("a hostile frame length is refused");
        assert!(
            error.detail().contains("larger than the client reads"),
            "the sum is checked, so a hostile length is refused rather than wrapped: {error}"
        );
    }

    #[test]
    fn refuses_a_certificate_that_does_not_verify() {
        let certificate = committed_certificate();
        let roots = trust_store(Path::new(CERTIFICATE_PATH)).expect("the certificate is an anchor");
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(persica_tls::provider()),
        )
        .build()
        .expect("the verifier is built");
        let now = UnixTime::since_unix_epoch(Duration::from_secs(INSIDE_VALIDITY));
        let name = ServerName::try_from("localhost").expect("the name is a DNS name");
        assert!(
            verifier
                .verify_server_cert(&certificate, &[], &name, &[], now)
                .is_ok(),
            "the certificate verifies for the name that it asserts"
        );

        let address = ServerName::from(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(
            verifier
                .verify_server_cert(&certificate, &[], &address, &[], now)
                .is_ok(),
            "the certificate verifies for the loopback address that it asserts"
        );

        let other = ServerName::try_from("example.test").expect("the name is a DNS name");
        let error = verifier
            .verify_server_cert(&certificate, &[], &other, &[], now)
            .expect_err("a name that the certificate does not assert is refused");
        assert!(
            matches!(error, rustls::Error::InvalidCertificate(_)),
            "the verification fails on the certificate: {error}"
        );

        let mut altered = certificate.as_ref().to_vec();
        *altered.last_mut().expect("the certificate is not empty") ^= 0x01;
        let error = verifier
            .verify_server_cert(&CertificateDer::from(altered), &[], &name, &[], now)
            .expect_err("a certificate whose signature is altered is refused");
        assert!(
            matches!(error, rustls::Error::InvalidCertificate(_)),
            "the verification fails on the signature: {error}"
        );
    }

    /// Returns the certificate that the repository commits.
    fn committed_certificate() -> CertificateDer<'static> {
        let file = File::open(CERTIFICATE_PATH).expect("the committed certificate opens");
        CertificateDer::pem_reader_iter(file)
            .next()
            .expect("the file holds a certificate")
            .expect("the certificate parses")
    }

    /// Writes one temporary file and returns its path.    ///
    /// The name carries the process identifier and the test name, so two test
    /// runs that overlap cannot read each other's file.
    fn temporary_file(name: &str, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "persica-testkit-wire-{}-{name}",
            std::process::id()
        ));
        fs::write(&path, contents).expect("the temporary file is written");
        path
    }

    /// Returns a loopback port that no process listens on.
    fn unused_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port is bound");
        let port = listener.local_addr().expect("the address is read").port();
        drop(listener);
        port
    }

    // The listener below is the peer of the client under test: it completes a
    // TLS 1.3 handshake that negotiates `h2`, reads the request that the client
    // framed, and answers with what it read. The test therefore asserts that a
    // method, a header, and a body reach the peer and that a header reaches the
    // caller, over the same transport and under the same bounds as `get`.
    #[test]
    fn sends_a_method_a_header_and_a_body_and_reads_a_header_back() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port is bound");
        let address = listener.local_addr().expect("the address is read");
        let server = std::thread::spawn(move || serve_once(listener));

        let body = b"the client sends this body, and the listener answers with it";
        let request = Request::new(Method::POST)
            .with_header(
                HeaderName::from_static("x-conformance-request"),
                HeaderValue::from_static("present"),
            )
            .with_body(body.to_vec());
        let url = format!("https://127.0.0.1:{}/echo", address.port());
        let response = send(&url, Some(Path::new(CERTIFICATE_PATH)), &request)
            .expect("the exchange answers over the trusted certificate");
        server.join().expect("the listener completes");

        assert_eq!(response.status(), 200);
        assert_eq!(
            response.protocol(),
            Protocol::H2,
            "the exchange negotiated h2"
        );
        assert_eq!(
            response.body(),
            body,
            "the listener received the body and echoed it"
        );
        assert_eq!(
            response.header(&HeaderName::from_static("x-conformance-method")),
            Some("POST"),
            "the listener received the method of the request"
        );
        assert_eq!(
            response.header(&HeaderName::from_static("x-conformance-request")),
            Some("present"),
            "the listener received the header of the request, and the client read a header back"
        );
        assert_eq!(
            response.content_type(),
            None,
            "an answer that carries no media type reports none"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_async_completes_an_exchange_on_the_caller_runtime() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port is bound");
        let address = listener.local_addr().expect("the address is read");
        let server = std::thread::spawn(move || serve_once(listener));

        // A 64 KiB request needs a window update before the last byte can
        // arrive. This exercises the connection driver even on fast loopback.
        let body = vec![b'x'; MAX_REQUEST_BODY_BYTES];
        let request = Request::new(Method::POST)
            .with_header(
                HeaderName::from_static("x-conformance-request"),
                HeaderValue::from_static("async"),
            )
            .with_body(body.clone());
        let url = format!("https://127.0.0.1:{}/echo", address.port());
        let response = send_async(&url, Some(Path::new(CERTIFICATE_PATH)), &request)
            .await
            .expect("the async exchange answers over the trusted certificate");
        tokio::task::spawn_blocking(move || server.join().expect("the listener completes"))
            .await
            .expect("join task completes");

        assert_eq!(response.status(), 200);
        assert_eq!(response.protocol(), Protocol::H2);
        assert_eq!(response.body(), body);
        assert_eq!(
            response.header(&HeaderName::from_static("x-conformance-request")),
            Some("async")
        );
    }

    #[test]
    fn refuses_a_request_body_past_the_limit() {
        let request = Request::new(Method::POST).with_body(vec![0_u8; MAX_REQUEST_BODY_BYTES + 1]);
        let error = send(
            "https://127.0.0.1:8443/",
            Some(Path::new(CERTIFICATE_PATH)),
            &request,
        )
        .expect_err("a body past the limit is refused before any connection");
        assert!(matches!(error, FetchError::Framing(_)), "{error}");
        assert!(
            error.detail().contains("the request body is larger"),
            "the refusal names the bound: {error}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn assert_http1_refused_passes_on_h2_only_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port is bound");
        let address = listener.local_addr().expect("the address is read");
        let server = std::thread::spawn(move || accept_tls_once(listener, &[b"h2"]));

        let url = format!("https://127.0.0.1:{}/", address.port());
        let outcome = assert_http1_refused_async(&url, Path::new(CERTIFICATE_PATH)).await;
        tokio::task::spawn_blocking(move || server.join().expect("the listener completes"))
            .await
            .expect("join task completes");

        assert_eq!(
            outcome,
            Ok(()),
            "an h2-only listener refuses an http/1.1 ALPN offer"
        );
    }

    #[test]
    fn assert_http1_refused_fails_on_closed_port() {
        let port = unused_port();
        let url = format!("https://127.0.0.1:{port}/");
        let error = assert_http1_refused(&url, Path::new(CERTIFICATE_PATH))
            .expect_err("a closed port must fail as a transport error");
        assert!(matches!(error, FetchError::Transport(_)), "{error}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn assert_http1_refused_fails_on_http1_accepting_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port is bound");
        let address = listener.local_addr().expect("the address is read");
        let server = std::thread::spawn(move || accept_tls_once(listener, &[b"http/1.1"]));

        let url = format!("https://127.0.0.1:{}/", address.port());
        let error = assert_http1_refused_async(&url, Path::new(CERTIFICATE_PATH))
            .await
            .expect_err("an http/1.1-accepting listener must fail the refusal probe");
        tokio::task::spawn_blocking(move || server.join().expect("the listener completes"))
            .await
            .expect("join task completes");

        assert!(matches!(error, FetchError::Protocol(_)), "{error}");
    }

    /// Accepts one TLS 1.3 handshake with the specified ALPN protocol list.
    fn accept_tls_once(listener: TcpListener, alpn: &[&[u8]]) {
        listener
            .set_nonblocking(true)
            .expect("the committed listener becomes non-blocking");
        let acceptor = TlsAcceptor::from(server_config_with_alpn(alpn));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the runtime starts");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener)
                .expect("the listener registers with the runtime");
            let (stream, _) = listener.accept().await.expect("the connection arrives");
            let _ = acceptor.accept(stream).await;
        });
    }

    /// Serves one request over the committed pair and answers with what it read.
    ///
    /// The listener answers with the method, the request header, and the body
    /// that it received, so a client that drops a part of the request fails the
    /// test rather than the listener.
    fn serve_once(listener: TcpListener) {
        listener
            .set_nonblocking(true)
            .expect("the committed listener becomes non-blocking");
        let acceptor = TlsAcceptor::from(server_config());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the runtime starts");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener)
                .expect("the listener registers with the runtime");
            let (stream, _) = listener.accept().await.expect("the connection arrives");
            let tls = acceptor
                .accept(stream)
                .await
                .expect("the handshake completes");
            let mut connection = h2::server::handshake(tls)
                .await
                .expect("the preface completes");
            let (request, mut respond) = connection
                .accept()
                .await
                .expect("the peer sends one request")
                .expect("the request headers arrive");
            let echo = async move {
                let method = request.method().as_str().to_owned();
                let header = request
                    .headers()
                    .get("x-conformance-request")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("absent")
                    .to_owned();
                let mut body = Vec::new();
                let mut stream = request.into_body();
                while let Some(frame) = stream.data().await {
                    let frame = frame.expect("a body frame arrives");
                    body.extend_from_slice(&frame);
                    let _ = stream.flow_control().release_capacity(frame.len());
                }
                let answer = http::Response::builder()
                    .status(200)
                    .header("x-conformance-method", method)
                    .header("x-conformance-request", header)
                    .body(())
                    .expect("the answer is built");
                let mut send = respond
                    .send_response(answer, false)
                    .expect("the answer is sent");
                send.send_data(body.into(), true).expect("the body is sent");
            };
            // The connection must read DATA frames and flush window updates
            // while the echo handler waits for the rest of the request.
            let driver = std::future::poll_fn(|cx| connection.poll_closed(cx));
            let ((), closed) = tokio::join!(echo, driver);
            closed.expect("the exchange completes");
        });
    }

    /// Builds the listener configuration from the committed certificate and key.
    ///
    /// # Security invariant
    ///
    /// The configuration serves TLS 1.3 with `h2` alone and the committed
    /// development pair, which is the pair that the client trusts. The resolver
    /// returns the one key for every handshake, so the listener cannot present a
    /// certificate that the client did not name.
    fn server_config() -> Arc<rustls::ServerConfig> {
        server_config_with_alpn(&[b"h2"])
    }

    /// Builds a TLS 1.3 listener configuration with the given ALPN protocol list.
    fn server_config_with_alpn(alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
        let provider = persica_tls::provider();
        let certificate = committed_certificate();
        let key = PrivateKeyDer::from_pem_file(KEY_PATH).expect("the committed key opens");
        let certified = CertifiedKey::from_der(vec![certificate], key, &provider)
            .expect("the committed key and certificate load");
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 is available")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(OneKey(Arc::new(certified))));
        config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
        Arc::new(config)
    }

    /// The resolver that presents the one committed pair.
    #[derive(Debug)]
    struct OneKey(Arc<CertifiedKey>);

    impl ResolvesServerCert for OneKey {
        fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }
}
