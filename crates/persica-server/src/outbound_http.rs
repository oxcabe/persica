//! SSRF-hardened pure-Rust outbound TLS 1.3 HTTP client (`h2` default with
//! opt-in HTTP/1.1 fallback).
//!
//! Scoped strictly to external federated JWK Set fetches (`external_keys`) and
//! Client ID Metadata Document fetches (`client_metadata`). Performs DNS
//! resolution once, validates every resolved IP address against
//! [`is_globally_routable_ip`] (unless the explicit test opt-in is enabled),
//! connects directly to the pinned [`SocketAddr`] while verifying TLS 1.3 SNI
//! and certificate hostname against the original host, refuses all `3xx`
//! redirects, enforces a 5-second total deadline, caps concurrent in-flight
//! requests at [`MAX_CONCURRENT_OUTBOUND_REQUESTS`], requires a JSON
//! `Content-Type`, rejects oversized `Content-Length` headers before reading
//! frames, and caps response bodies at 64 KiB.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::time::Duration;
use std::error::Error;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use carozo::{
    ClientMetadataUrl, HttpsEndpointUrl, MAX_CIMD_DOCUMENT_BYTES, MAX_EXTERNAL_JWKS_BYTES,
};
use http::header::{
    ACCEPT, CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, USER_AGENT,
};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::Empty;
use hyper::client::conn::http1;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

use crate::http2_transport::{
    AbortOnDrop, BodyCollectError, OutboundAlpn, RootStorePolicy, TransportConfigError,
    build_outbound_tls_connector, collect_bounded_body,
};

/// Maximum response body size accepted from an outbound JWKS endpoint (64 KiB).
pub const MAX_OUTBOUND_BODY_BYTES: usize = MAX_EXTERNAL_JWKS_BYTES;

/// Total end-to-end timeout covering DNS lookup, TCP connect, TLS 1.3
/// handshake, HTTP exchange, and bounded body read (5 seconds).
pub const OUTBOUND_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of concurrent outbound HTTPS requests admitted across one
/// [`OutboundHttpClient`] instance.
pub const MAX_CONCURRENT_OUTBOUND_REQUESTS: usize = 64;

/// Maximum response header count accepted on a hardened outbound HTTP/1.1
/// fallback connection.
const MAX_OUTBOUND_HTTP1_HEADERS: usize = 64;

/// Maximum response header list size accepted on an outbound HTTP/2
/// connection (64 KiB).
const MAX_OUTBOUND_HTTP2_HEADER_LIST_SIZE: u32 = 64 * 1024;

/// User-Agent header emitted on outbound HTTPS JSON fetch requests.
const OUTBOUND_USER_AGENT: &str = concat!("persica/", env!("CARGO_PKG_VERSION"));

/// Outbound HTTP protocol negotiation policy over TLS 1.3.
///
/// # Security Invariant
///
/// Defaults to [`OutboundProtocolPolicy::H2Only`] so outbound origins must
/// negotiate HTTP/2 unless an operator explicitly enables HTTP/1.1 fallback.
/// Neither variant permits TLS 1.2 or cleartext HTTP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OutboundProtocolPolicy {
    /// Require TLS 1.3 with ALPN `h2` exclusively.
    #[default]
    H2Only,
    /// Prefer TLS 1.3 with ALPN `h2`, and fall back to single-use hardened
    /// HTTP/1.1 when the origin negotiates `http/1.1` or omits ServerHello
    /// ALPN.
    H2WithHttp1Fallback,
}

/// Reports whether `ip` is a globally routable public unicast IP address.
///
/// # Security Invariant
///
/// Denies loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks
/// (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local and cloud
/// instance metadata ranges (`169.254.0.0/16`, `fe80::/10`), CGNAT shared
/// address space (`100.64.0.0/10`), IPv6 Unique Local Addresses (`fc00::/7`),
/// unspecified addresses (`0.0.0.0/8`, `::`), multicast, broadcast,
/// documentation, benchmarking, NAT64, Teredo, 6to4, site-local, and reserved
/// blocks. IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) are unpacked to IPv4
/// and re-evaluated against the IPv4 rules.
#[must_use]
pub const fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_v4(v4),
        IpAddr::V6(v6) => is_globally_routable_v6(v6),
    }
}

/// Pure IPv4 global-routability predicate.
const fn is_globally_routable_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    if octets[0] == 0 {
        return false;
    }
    // 10.0.0.0/8 (RFC 1918)
    if octets[0] == 10 {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT / shared address space)
    if octets[0] == 100 && (octets[1] & 0xc0) == 64 {
        return false;
    }
    // 127.0.0.0/8 (loopback)
    if octets[0] == 127 {
        return false;
    }
    // 169.254.0.0/16 (link-local & cloud IMDS 169.254.169.254)
    if octets[0] == 169 && octets[1] == 254 {
        return false;
    }
    // 172.16.0.0/12 (RFC 1918)
    if octets[0] == 172 && (octets[1] & 0xf0) == 16 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return false;
    }
    // 192.0.2.0/24 (TEST-NET-1 documentation)
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 2 {
        return false;
    }
    // 192.88.99.0/24 (deprecated 6to4 relay anycast)
    if octets[0] == 192 && octets[1] == 88 && octets[2] == 99 {
        return false;
    }
    // 192.168.0.0/16 (RFC 1918)
    if octets[0] == 192 && octets[1] == 168 {
        return false;
    }
    // 198.18.0.0/15 (RFC 2544 benchmarking)
    if octets[0] == 198 && (octets[1] & 0xfe) == 18 {
        return false;
    }
    // 198.51.100.0/24 (TEST-NET-2 documentation)
    if octets[0] == 198 && octets[1] == 51 && octets[2] == 100 {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3 documentation)
    if octets[0] == 203 && octets[1] == 0 && octets[2] == 113 {
        return false;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + 255.255.255.255 broadcast)
    if octets[0] >= 224 {
        return false;
    }
    true
}

/// Pure IPv6 global-routability predicate.
const fn is_globally_routable_v6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();

    // Unpack IPv4-mapped IPv6 (`::ffff:0:0/96`) and re-evaluate as IPv4.
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0xffff {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_globally_routable_v4(v4);
    }

    // Only admit IANA Global Unicast (`2000::/3`), which automatically denies
    // `::` (unspecified), `::1` (loopback), `::/96` (IPv4-compatible),
    // `64:ff9b::/96` (NAT64), `100::/64` (discard), `fc00::/7` (ULA),
    // `fe80::/10` (link-local), `fec0::/10` (site-local), and `ff00::/8`
    // (multicast).
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }

    // 2001:0000::/32 (Teredo)
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return false;
    }
    // 2001:0002::/48 (benchmarking)
    if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000 {
        return false;
    }
    // 2001:0010::/28 (ORCHID) and 2001:0020::/28 (ORCHIDv2)
    if seg[0] == 0x2001 && ((seg[1] & 0xfff0) == 0x0010 || (seg[1] & 0xfff0) == 0x0020) {
        return false;
    }
    // 2001:0db8::/32 (documentation)
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    // 2002::/16 (6to4 — embeds arbitrary IPv4)
    if seg[0] == 0x2002 {
        return false;
    }
    // 3fff::/20 (RFC 9637 documentation prefix)
    if seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000 {
        return false;
    }

    true
}

/// Caching directive parsed from outbound HTTP `Cache-Control` response headers.
///
/// # Security invariant
///
/// Represents `no-store`/`no-cache` and cacheable responses as mutually
/// exclusive states so callers cannot read a `max-age` duration when the origin
/// forbade caching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CachePolicy {
    /// At least one `Cache-Control` header carried `no-store` or `no-cache`.
    NoStore,
    /// The response can be cached, optionally capped by `max-age`.
    Cacheable {
        /// Optional `Cache-Control: max-age=<seconds>` directive when valid.
        max_age: Option<Duration>,
    },
}

/// Successful bounded JSON response from an outbound HTTPS endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundJsonResponse {
    /// UTF-8 JSON body guaranteed not to exceed the caller-enforced byte limit.
    pub body: String,
    /// Caching policy derived from every `Cache-Control` response header.
    pub(crate) cache_policy: CachePolicy,
}

/// Reason an outbound HTTPS JSON fetch failed or was refused.
///
/// # Security Invariant
///
/// Error variants carry no response bodies, credentials, or internal socket
/// details beyond the failure category.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboundHttpError {
    /// Client TLS configuration or optional CA bundle failed to load.
    Config(String),
    /// The endpoint URL could not be split into host, port, and request path.
    InvalidUrl,
    /// Global outbound request concurrency reached
    /// [`MAX_CONCURRENT_OUTBOUND_REQUESTS`].
    CapacityExhausted,
    /// DNS resolution failed or returned zero addresses.
    DnsResolutionFailed,
    /// One or more resolved IP addresses failed the SSRF global-routability
    /// check.
    BlockedAddress,
    /// TCP connection, TLS 1.3 handshake, or HTTP exchange failed.
    TransportFailed,
    /// The request exceeded [`OUTBOUND_REQUEST_TIMEOUT`].
    TimedOut,
    /// The remote server answered with a `3xx` redirect status, which is
    /// unconditionally refused.
    RedirectRefused(StatusCode),
    /// The remote server answered with a non-`200` HTTP status.
    UnexpectedStatus(StatusCode),
    /// The response omitted a JSON `Content-Type`, exceeded the body byte
    /// limit, or contained invalid UTF-8.
    BodyTooLargeOrInvalid,
}

impl fmt::Display for OutboundHttpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutboundHttpError::Config(msg) => {
                write!(formatter, "outbound HTTP configuration error: {msg}")
            }
            OutboundHttpError::InvalidUrl => {
                formatter.write_str("invalid outbound HTTPS endpoint URL")
            }
            OutboundHttpError::CapacityExhausted => {
                formatter.write_str("outbound HTTPS request concurrency limit reached")
            }
            OutboundHttpError::DnsResolutionFailed => {
                formatter.write_str("DNS resolution failed for outbound endpoint")
            }
            OutboundHttpError::BlockedAddress => {
                formatter.write_str("outbound endpoint resolved to a non-global address")
            }
            OutboundHttpError::TransportFailed => {
                formatter.write_str("outbound TLS 1.3 / HTTP transport failed")
            }
            OutboundHttpError::TimedOut => formatter.write_str("outbound HTTPS request timed out"),
            OutboundHttpError::RedirectRefused(status) => {
                write!(formatter, "outbound HTTPS redirect refused ({status})")
            }
            OutboundHttpError::UnexpectedStatus(status) => write!(
                formatter,
                "outbound HTTPS endpoint returned status {status}"
            ),
            OutboundHttpError::BodyTooLargeOrInvalid => formatter.write_str(
                "outbound response had non-JSON content type, exceeded limit, or was invalid UTF-8",
            ),
        }
    }
}

impl Error for OutboundHttpError {}

/// SSRF-hardened pure-Rust HTTPS (TLS 1.3, `h2` default with opt-in HTTP/1.1
/// fallback) client for external JWKS and Client ID Metadata Document
/// endpoints.
///
/// # Security Invariant
///
/// Enforces TLS 1.3 exclusively, requires ALPN `h2` by default (or prefers
/// `h2` with single-use hardened HTTP/1.1 fallback when configured with
/// [`OutboundProtocolPolicy::H2WithHttp1Fallback`]), bounds concurrent
/// requests globally at [`MAX_CONCURRENT_OUTBOUND_REQUESTS`], resolves DNS
/// once, validates every resolved IP address through
/// [`is_globally_routable_ip`] (unless `allow_private_ips_for_tests` is
/// explicitly enabled), dials the pinned [`SocketAddr`] directly, verifies TLS
/// certificates against the original URL host, refuses all `3xx` redirects,
/// requires a JSON `Content-Type` media type, rejects oversized declared
/// `Content-Length` headers before reading body frames, caps decoded response
/// bodies, and enforces a 5-second total timeout.
#[derive(Clone)]
pub struct OutboundHttpClient {
    connector: TlsConnector,
    protocol_policy: OutboundProtocolPolicy,
    allow_private_ips_for_tests: bool,
    timeout: Duration,
    concurrency: Arc<Semaphore>,
}

impl fmt::Debug for OutboundHttpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundHttpClient")
            .field("protocol_policy", &self.protocol_policy)
            .field(
                "allow_private_ips_for_tests",
                &self.allow_private_ips_for_tests,
            )
            .field("timeout", &self.timeout)
            .field("available_permits", &self.concurrency.available_permits())
            .finish_non_exhaustive()
    }
}

impl OutboundHttpClient {
    /// Builds an outbound HTTPS client pinned to TLS 1.3 and `h2` ALPN,
    /// trusting built-in pure-Rust `webpki-roots` plus any optional PEM
    /// certificates in `ca_bundle`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`OutboundHttpError::Config`] when `ca_bundle` cannot be read
    /// or contains no valid PEM certificates, or when `rustls` rejects TLS 1.3
    /// configuration.
    pub fn new(
        ca_bundle: Option<&Path>,
        allow_private_ips_for_tests: bool,
    ) -> Result<OutboundHttpClient, OutboundHttpError> {
        Self::with_protocol_policy(
            ca_bundle,
            allow_private_ips_for_tests,
            OutboundProtocolPolicy::H2Only,
        )
    }

    /// Builds an outbound HTTPS client with an explicit
    /// [`OutboundProtocolPolicy`], trusting built-in pure-Rust `webpki-roots`
    /// plus any optional PEM certificates in `ca_bundle`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`OutboundHttpError::Config`] when `ca_bundle` cannot be read
    /// or contains no valid PEM certificates, or when `rustls` rejects TLS 1.3
    /// configuration.
    pub fn with_protocol_policy(
        ca_bundle: Option<&Path>,
        allow_private_ips_for_tests: bool,
        protocol_policy: OutboundProtocolPolicy,
    ) -> Result<OutboundHttpClient, OutboundHttpError> {
        let alpn = match protocol_policy {
            OutboundProtocolPolicy::H2Only => OutboundAlpn::H2Only,
            OutboundProtocolPolicy::H2WithHttp1Fallback => OutboundAlpn::H2OrHttp1,
        };
        let connector =
            build_outbound_tls_connector(RootStorePolicy::WebPkiAndOptionalBundle(ca_bundle), alpn)
                .map_err(|error| match error {
                    TransportConfigError::CaBundle(err) => {
                        OutboundHttpError::Config(err.display_with_label("CA bundle"))
                    }
                    TransportConfigError::Tls(_) => {
                        OutboundHttpError::Config(String::from("TLS 1.3 configuration failed"))
                    }
                })?;

        Ok(OutboundHttpClient {
            connector,
            protocol_policy,
            allow_private_ips_for_tests,
            timeout: OUTBOUND_REQUEST_TIMEOUT,
            concurrency: Arc::new(Semaphore::new(MAX_CONCURRENT_OUTBOUND_REQUESTS)),
        })
    }

    /// Returns the configured outbound HTTP protocol negotiation policy.
    #[must_use]
    pub const fn protocol_policy(&self) -> OutboundProtocolPolicy {
        self.protocol_policy
    }

    /// Overrides the global concurrency semaphore bound for unit tests.
    #[cfg(test)]
    pub(crate) fn with_max_concurrent_requests(mut self, max_concurrent: usize) -> Self {
        self.concurrency = Arc::new(Semaphore::new(max_concurrent));
        self
    }

    /// Executes one SSRF-hardened HTTPS `GET` request returning a bounded
    /// UTF-8 JSON body (up to 64 KiB) and parsed `Cache-Control` directives.
    pub async fn get_json(
        &self,
        url: &HttpsEndpointUrl,
    ) -> Result<OutboundJsonResponse, OutboundHttpError> {
        let path_and_query = url.path_and_query();
        self.execute_bounded(
            url.unbracketed_host(),
            url.port(),
            url.authority(),
            path_and_query.as_ref(),
            MAX_OUTBOUND_BODY_BYTES,
        )
        .await
    }

    /// Executes one SSRF-hardened HTTPS `GET` request for a Client ID Metadata
    /// Document, enforcing the stricter 32 KiB body ceiling
    /// ([`MAX_CIMD_DOCUMENT_BYTES`]) and returning parsed `Cache-Control`
    /// directives.
    pub async fn get_client_metadata(
        &self,
        url: &ClientMetadataUrl,
    ) -> Result<OutboundJsonResponse, OutboundHttpError> {
        let path_and_query = url.path_and_query();
        self.execute_bounded(
            url.unbracketed_host(),
            url.port(),
            url.authority(),
            path_and_query.as_ref(),
            MAX_CIMD_DOCUMENT_BYTES,
        )
        .await
    }

    async fn execute_bounded(
        &self,
        host: &str,
        port: u16,
        authority: &str,
        path_and_query: &str,
        max_body_bytes: usize,
    ) -> Result<OutboundJsonResponse, OutboundHttpError> {
        let _permit = Arc::clone(&self.concurrency)
            .try_acquire_owned()
            .map_err(|_| OutboundHttpError::CapacityExhausted)?;
        tokio::time::timeout(
            self.timeout,
            self.get_json_parts(host, port, authority, path_and_query, max_body_bytes),
        )
        .await
        .map_err(|_| OutboundHttpError::TimedOut)?
    }

    async fn get_json_parts(
        &self,
        host: &str,
        port: u16,
        authority: &str,
        path_and_query: &str,
        max_body_bytes: usize,
    ) -> Result<OutboundJsonResponse, OutboundHttpError> {
        let server_name =
            ServerName::try_from(host.to_owned()).map_err(|_| OutboundHttpError::InvalidUrl)?;

        // Resolve DNS once and validate EVERY returned address before dialing.
        let resolved: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            let iter = lookup_host((host, port))
                .await
                .map_err(|_| OutboundHttpError::DnsResolutionFailed)?;
            iter.collect()
        };

        if resolved.is_empty() {
            return Err(OutboundHttpError::DnsResolutionFailed);
        }

        if !self.allow_private_ips_for_tests {
            for addr in &resolved {
                if !is_globally_routable_ip(addr.ip()) {
                    return Err(OutboundHttpError::BlockedAddress);
                }
            }
        }

        // Connect strictly to the validated pinned SocketAddr(s) without
        // re-invoking DNS resolution.
        let mut connected: Option<TcpStream> = None;
        for addr in resolved {
            if let Ok(stream) = TcpStream::connect(addr).await {
                let _ = stream.set_nodelay(true);
                connected = Some(stream);
                break;
            }
        }
        let tcp = connected.ok_or(OutboundHttpError::TransportFailed)?;

        let tls_stream = self
            .connector
            .connect(server_name, tcp)
            .await
            .map_err(|_| OutboundHttpError::TransportFailed)?;

        enum NegotiatedProtocol {
            Http2,
            Http1,
        }

        let negotiated = match (self.protocol_policy, tls_stream.get_ref().1.alpn_protocol()) {
            (OutboundProtocolPolicy::H2Only, Some(b"h2")) => NegotiatedProtocol::Http2,
            (OutboundProtocolPolicy::H2Only, _) => return Err(OutboundHttpError::TransportFailed),
            (OutboundProtocolPolicy::H2WithHttp1Fallback, Some(b"h2")) => NegotiatedProtocol::Http2,
            (OutboundProtocolPolicy::H2WithHttp1Fallback, Some(b"http/1.1") | None) => {
                NegotiatedProtocol::Http1
            }
            (OutboundProtocolPolicy::H2WithHttp1Fallback, Some(_)) => {
                return Err(OutboundHttpError::TransportFailed);
            }
        };

        let (_driver, response) = match negotiated {
            NegotiatedProtocol::Http2 => {
                let (mut sender, conn) = http2::Builder::new(TokioExecutor::new())
                    .max_header_list_size(MAX_OUTBOUND_HTTP2_HEADER_LIST_SIZE)
                    .handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|_| OutboundHttpError::TransportFailed)?;
                let driver = AbortOnDrop::spawn(async move {
                    let _ = conn.await;
                });

                let request = Request::builder()
                    .method(Method::GET)
                    .uri(format!("https://{authority}{path_and_query}"))
                    .header(ACCEPT, "application/json")
                    .header(USER_AGENT, OUTBOUND_USER_AGENT)
                    .body(Empty::<Bytes>::new())
                    .map_err(|_| OutboundHttpError::InvalidUrl)?;

                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|_| OutboundHttpError::TransportFailed)?;
                (driver, response)
            }
            NegotiatedProtocol::Http1 => {
                let (mut sender, conn) = http1::Builder::new()
                    .allow_obsolete_multiline_headers_in_responses(false)
                    .allow_spaces_after_header_name_in_responses(false)
                    .ignore_invalid_headers_in_responses(false)
                    .max_headers(MAX_OUTBOUND_HTTP1_HEADERS)
                    .max_buf_size(MAX_OUTBOUND_BODY_BYTES)
                    .handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|_| OutboundHttpError::TransportFailed)?;
                let driver = AbortOnDrop::spawn(async move {
                    let _ = conn.await;
                });

                let request = Request::builder()
                    .method(Method::GET)
                    .uri(path_and_query)
                    .header(HOST, authority)
                    .header(CONNECTION, "close")
                    .header(ACCEPT, "application/json")
                    .header(USER_AGENT, OUTBOUND_USER_AGENT)
                    .body(Empty::<Bytes>::new())
                    .map_err(|_| OutboundHttpError::InvalidUrl)?;

                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|_| OutboundHttpError::TransportFailed)?;
                (driver, response)
            }
        };

        let status = response.status();
        if status.is_redirection() {
            return Err(OutboundHttpError::RedirectRefused(status));
        }
        if status != StatusCode::OK {
            return Err(OutboundHttpError::UnexpectedStatus(status));
        }

        if !has_json_content_type(response.headers()) {
            return Err(OutboundHttpError::BodyTooLargeOrInvalid);
        }

        check_declared_content_length(response.headers(), max_body_bytes)?;

        let cache_policy = parse_cache_control_headers(response.headers().get_all(CACHE_CONTROL));

        let collected = collect_bounded_body(response.into_body(), max_body_bytes, None)
            .await
            .map_err(|error| match error {
                BodyCollectError::TooLarge => OutboundHttpError::BodyTooLargeOrInvalid,
                BodyCollectError::TimedOut => OutboundHttpError::TimedOut,
                BodyCollectError::Stream(_) => OutboundHttpError::TransportFailed,
            })?;

        let text = String::from_utf8(collected.data)
            .map_err(|_| OutboundHttpError::BodyTooLargeOrInvalid)?;
        Ok(OutboundJsonResponse {
            body: text,
            cache_policy,
        })
    }
}

/// Rejects responses whose declared `Content-Length` header is malformed,
/// contradictory, or greater than `max_body_bytes` before reading body frames.
fn check_declared_content_length(
    headers: &HeaderMap,
    max_body_bytes: usize,
) -> Result<(), OutboundHttpError> {
    let mut declared: Option<usize> = None;
    for value in headers.get_all(CONTENT_LENGTH) {
        let Ok(raw) = value.to_str() else {
            return Err(OutboundHttpError::BodyTooLargeOrInvalid);
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(OutboundHttpError::BodyTooLargeOrInvalid);
        }
        let Ok(len) = trimmed.parse::<usize>() else {
            return Err(OutboundHttpError::BodyTooLargeOrInvalid);
        };
        if len > max_body_bytes {
            return Err(OutboundHttpError::BodyTooLargeOrInvalid);
        }
        if let Some(prev) = declared
            && prev != len
        {
            return Err(OutboundHttpError::BodyTooLargeOrInvalid);
        }
        declared = Some(len);
    }
    Ok(())
}

/// Validates that `headers` contains exactly one `Content-Type` header whose
/// media type is `application/json` or `application/*+json` (case-insensitive,
/// permitting optional parameters such as `; charset=utf-8`).
fn has_json_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(first) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    if raw.len() > 256 {
        return false;
    }
    let media_type = raw.split(';').next().unwrap_or("").trim();
    is_json_media_type(media_type)
}

/// Reports whether `media_type` is `application/json` or a structured-syntax
/// `application/<subtype>+json` media type (case-insensitive).
fn is_json_media_type(media_type: &str) -> bool {
    if media_type.eq_ignore_ascii_case("application/json") {
        return true;
    }
    let bytes = media_type.as_bytes();
    let prefix = b"application/";
    let suffix = b"+json";
    if bytes.len() <= prefix.len() + suffix.len() {
        return false;
    }
    if !bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
        || !bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    {
        return false;
    }
    let subtype_prefix = &bytes[prefix.len()..bytes.len() - suffix.len()];
    subtype_prefix
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// Scans every `Cache-Control` response header value for `no-store`,
/// `no-cache`, and `max-age=<seconds>` directives using a bounded linear
/// scanner.
///
/// Fails closed to [`CachePolicy::NoStore`] when any `Cache-Control` header
/// exceeds 1,024 bytes or cannot be decoded as valid UTF-8 header text.
fn parse_cache_control_headers<'a>(
    headers: impl IntoIterator<Item = &'a HeaderValue>,
) -> CachePolicy {
    let mut max_age: Option<Duration> = None;
    let mut no_store = false;
    for value in headers {
        let Ok(raw) = value.to_str() else {
            return CachePolicy::NoStore;
        };
        if raw.len() > 1_024 {
            return CachePolicy::NoStore;
        }
        for directive in raw.split(',') {
            let trimmed = directive.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (name, raw_val) = match trimmed.split_once('=') {
                Some((n, v)) => (n.trim(), Some(v)),
                None => (trimmed, None),
            };
            if name.eq_ignore_ascii_case("no-store") || name.eq_ignore_ascii_case("no-cache") {
                no_store = true;
                continue;
            }
            if name.eq_ignore_ascii_case("max-age")
                && let Some(raw_val) = raw_val
            {
                let val = raw_val.trim().trim_matches('"');
                if !val.is_empty()
                    && val.len() <= 10
                    && val.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(secs) = val.parse::<u64>()
                {
                    let parsed = Duration::from_secs(secs);
                    max_age = Some(match max_age {
                        Some(existing) => existing.min(parsed),
                        None => parsed,
                    });
                }
            }
        }
    }
    if no_store {
        CachePolicy::NoStore
    } else {
        CachePolicy::Cacheable { max_age }
    }
}

/// Parses `max-age=<seconds>` from an HTTP `Cache-Control` header value using
/// a bounded linear scanner.
#[cfg(test)]
pub(crate) fn parse_cache_control_max_age(header: &str) -> Option<Duration> {
    let value = HeaderValue::from_str(header).ok()?;
    match parse_cache_control_headers([&value]) {
        CachePolicy::NoStore => None,
        CachePolicy::Cacheable { max_age } => max_age,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_guard_blocks_all_private_and_special_ranges_and_permits_public_ips() {
        let blocked = [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.254",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:192.168.0.1",
            "64:ff9b::1.2.3.4",
            "100::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2002:c0a8:0101::1",
            "3fff::1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().expect("valid IP literal");
            assert!(
                !is_globally_routable_ip(ip),
                "expected SSRF guard to deny {raw}"
            );
        }

        let permitted = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.254",
            "100.128.0.1",
            "172.15.255.254",
            "172.32.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:93.184.216.34",
        ];
        for raw in permitted {
            let ip: IpAddr = raw.parse().expect("valid IP literal");
            assert!(
                is_globally_routable_ip(ip),
                "expected SSRF guard to permit public IP {raw}"
            );
        }
    }

    #[test]
    fn cache_control_max_age_parses_cleanly() {
        assert_eq!(
            parse_cache_control_max_age("public, max-age=600, must-revalidate"),
            Some(Duration::from_secs(600))
        );
        assert_eq!(
            parse_cache_control_max_age("MAX-AGE=\"120\""),
            Some(Duration::from_secs(120))
        );
        assert_eq!(parse_cache_control_max_age("no-store"), None);
        assert_eq!(parse_cache_control_max_age("max-age=-10"), None);
    }

    #[tokio::test]
    async fn abort_on_drop_cancels_spawned_driver_task() {
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
        struct NotifyOnDrop(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for NotifyOnDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        let guard = AbortOnDrop::spawn(async move {
            let _marker = NotifyOnDrop(Some(dropped_tx));
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        drop(guard);

        tokio::time::timeout(Duration::from_secs(1), dropped_rx)
            .await
            .expect("driver task must abort promptly when AbortOnDrop drops")
            .expect("drop marker must fire on abort");
    }

    #[test]
    fn https_endpoint_url_components_handle_uppercase_query_only_and_ipv6() {
        let upper = HttpsEndpointUrl::parse("HTTPS://IDP.EXAMPLE:8443?v=1").expect("valid URL");
        assert_eq!(upper.unbracketed_host(), "IDP.EXAMPLE");
        assert_eq!(upper.port(), 8443);
        assert_eq!(upper.authority(), "IDP.EXAMPLE:8443");
        assert_eq!(upper.path_and_query().as_ref(), "/?v=1");
        assert!(ServerName::try_from(upper.unbracketed_host().to_owned()).is_ok());

        let ipv6 = HttpsEndpointUrl::parse("https://[::1]:8443/jwks").expect("valid IPv6 URL");
        assert_eq!(ipv6.unbracketed_host(), "::1");
        assert_eq!(ipv6.port(), 8443);
        assert_eq!(ipv6.authority(), "[::1]:8443");
        assert_eq!(ipv6.path_and_query().as_ref(), "/jwks");
        assert_eq!(
            ipv6.unbracketed_host().parse::<IpAddr>().expect("IPv6"),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert!(ServerName::try_from(ipv6.unbracketed_host().to_owned()).is_ok());
    }

    #[test]
    fn json_media_type_accepts_json_and_structured_suffix_and_rejects_non_json() {
        for accepted in [
            "application/json",
            "APPLICATION/JSON; charset=utf-8",
            "application/jwk-set+json",
            "application/oauth-client-metadata+json; charset=utf-8",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_str(accepted).unwrap());
            assert!(
                has_json_content_type(&headers),
                "expected JSON content type to pass: {accepted}"
            );
        }

        let empty = HeaderMap::new();
        assert!(!has_json_content_type(&empty));

        for rejected in [
            "text/html",
            "text/html; charset=utf-8",
            "text/plain",
            "application/xml",
            "application/+json",
            "application/bad/type+json",
            "application/json-extra",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_str(rejected).unwrap());
            assert!(
                !has_json_content_type(&headers),
                "expected non-JSON content type to fail: {rejected}"
            );
        }
    }

    #[test]
    fn cache_control_scans_all_headers_for_no_store_no_cache_and_max_age() {
        let mut headers = HeaderMap::new();
        headers.append(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300"),
        );
        headers.append(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        assert_eq!(
            parse_cache_control_headers(headers.get_all(CACHE_CONTROL)),
            CachePolicy::NoStore
        );

        let mut no_cache_headers = HeaderMap::new();
        no_cache_headers.append(CACHE_CONTROL, HeaderValue::from_static("NO-CACHE"));
        no_cache_headers.append(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
        assert_eq!(
            parse_cache_control_headers(no_cache_headers.get_all(CACHE_CONTROL)),
            CachePolicy::NoStore
        );

        let mut cacheable_headers = HeaderMap::new();
        cacheable_headers.append(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300"),
        );
        cacheable_headers.append(CACHE_CONTROL, HeaderValue::from_static("max-age=120"));
        assert_eq!(
            parse_cache_control_headers(cacheable_headers.get_all(CACHE_CONTROL)),
            CachePolicy::Cacheable {
                max_age: Some(Duration::from_secs(120)),
            }
        );
    }

    #[test]
    fn cache_control_fails_closed_on_oversized_or_non_utf8_header() {
        let mut oversized_headers = HeaderMap::new();
        oversized_headers.append(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300"),
        );
        let padding = "a".repeat(1_025);
        oversized_headers.append(
            CACHE_CONTROL,
            HeaderValue::from_str(&padding).expect("valid ASCII header value"),
        );
        assert_eq!(
            parse_cache_control_headers(oversized_headers.get_all(CACHE_CONTROL)),
            CachePolicy::NoStore,
            "Cache-Control header exceeding 1,024 bytes must fail closed to NoStore"
        );

        let mut non_utf8_headers = HeaderMap::new();
        non_utf8_headers.append(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300"),
        );
        non_utf8_headers.append(
            CACHE_CONTROL,
            HeaderValue::from_bytes(b"public, \xff").expect("raw bytes header value"),
        );
        assert_eq!(
            parse_cache_control_headers(non_utf8_headers.get_all(CACHE_CONTROL)),
            CachePolicy::NoStore,
            "non-UTF-8 Cache-Control header must fail closed to NoStore"
        );

        // Exact 1,024-byte valid header continues to parse normally.
        let prefix = "max-age=90, ";
        let exact = format!("{prefix}{}", "x".repeat(1_024 - prefix.len()));
        assert_eq!(exact.len(), 1_024);
        let mut exact_headers = HeaderMap::new();
        exact_headers.append(
            CACHE_CONTROL,
            HeaderValue::from_str(&exact).expect("valid 1024-byte header"),
        );
        assert_eq!(
            parse_cache_control_headers(exact_headers.get_all(CACHE_CONTROL)),
            CachePolicy::Cacheable {
                max_age: Some(Duration::from_secs(90)),
            }
        );
    }

    #[tokio::test]
    async fn live_h2_request_emits_https_scheme_authority_validates_content_type_and_cache_control()
    {
        use std::path::PathBuf;

        use http::Response;
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio::net::TcpListener;
        use tokio::sync::Mutex as AsyncMutex;
        use tokio_rustls::TlsAcceptor;

        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf();
        let cert_path = repo_root.join("fixtures/tls/dev-certificate.pem");
        let key_path = repo_root.join("fixtures/tls/dev-key.pem");
        let cert_pem = std::fs::read(&cert_path).expect("dev cert readable");
        let key_pem = std::fs::read(&key_path).expect("dev key readable");
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .map(|item| item.expect("valid cert PEM"))
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("valid key PEM");

        let mut server_cfg =
            rustls::ServerConfig::builder_with_provider(Arc::new(crate::tls::crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("valid server cert");
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let observed = Arc::new(AsyncMutex::new(
            Vec::<(Option<String>, Option<String>)>::new(),
        ));
        let observed_srv = Arc::clone(&observed);

        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let observed_srv = Arc::clone(&observed_srv);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut connection) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = connection.accept().await {
                        observed_srv.lock().await.push((
                            req.uri().scheme_str().map(str::to_owned),
                            req.uri().authority().map(|a| a.as_str().to_owned()),
                        ));
                        let (resp, body_bytes): (Response<()>, &'static [u8]) = match req
                            .uri()
                            .path()
                        {
                            "/ok.json" => (
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/jwk-set+json; charset=utf-8")
                                    .header(CACHE_CONTROL, "public, max-age=180")
                                    .header(CACHE_CONTROL, "no-store")
                                    .body(())
                                    .unwrap(),
                                b"{\"keys\":[]}",
                            ),
                            "/html" => (
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/html; charset=utf-8")
                                    .body(())
                                    .unwrap(),
                                b"<html>nope</html>",
                            ),
                            _ => (
                                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                b"{}",
                            ),
                        };
                        if let Ok(mut send_stream) = respond.send_response(resp, false) {
                            let _ = send_stream.send_data(Bytes::from_static(body_bytes), true);
                        }
                    }
                });
            }
        });

        let client = OutboundHttpClient::new(Some(&cert_path), true).expect("client builds");
        let authority = format!("127.0.0.1:{port}");

        // (a) + (c) Valid JSON + structured suffix, https scheme, authority, and multi-header Cache-Control.
        let ok_url = HttpsEndpointUrl::parse(&format!("https://{authority}/ok.json")).unwrap();
        let res = client
            .get_json(&ok_url)
            .await
            .expect("valid JSON response succeeds");
        assert_eq!(res.body, "{\"keys\":[]}");
        assert_eq!(
            res.cache_policy,
            CachePolicy::NoStore,
            "Cache-Control: no-store must yield CachePolicy::NoStore"
        );

        let recorded = observed.lock().await;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0.as_deref(), Some("https"));
        assert_eq!(recorded[0].1.as_deref(), Some(authority.as_str()));
        drop(recorded);

        // (b) Non-JSON and missing Content-Type fail closed with BodyTooLargeOrInvalid.
        let html_url = HttpsEndpointUrl::parse(&format!("https://{authority}/html")).unwrap();
        assert_eq!(
            client.get_json(&html_url).await,
            Err(OutboundHttpError::BodyTooLargeOrInvalid)
        );
        let missing_ct_url =
            HttpsEndpointUrl::parse(&format!("https://{authority}/missing-ct")).unwrap();
        assert_eq!(
            client.get_json(&missing_ct_url).await,
            Err(OutboundHttpError::BodyTooLargeOrInvalid)
        );

        // (d) Concurrency semaphore exhaustion fails fast with CapacityExhausted.
        let saturated = client.with_max_concurrent_requests(0);
        assert_eq!(
            saturated.get_json(&ok_url).await,
            Err(OutboundHttpError::CapacityExhausted)
        );

        server.abort();
    }
}
