//! Zero-dependency bounded OpenTelemetry OTLP trace exporter (`grpc` or `http`).
//!
//! Exports request-level server spans over HTTP/2 (`hyper`) using the existing
//! linear Proto3 wire encoder in [`crate::proto_wire`] and TLS 1.3 via
//! [`crate::tls::crypto_provider`] with zero additional crates.
//!
//! # Security invariant
//!
//! Request handlers enqueue spans strictly via non-blocking `try_send` on a
//! bounded channel (`64..=8192`) and drop spans rather than blocking or
//! failing authentication traffic when the queue fills or the collector is
//! unreachable. Every span attribute key and value is drawn from closed
//! compile-time static enums and numeric status codes so credentials, Bearer
//! tokens, passwords, cookies, principal names, client identifiers, and raw
//! query strings can never enter exported telemetry. Optional `Authorization`
//! header files require owner-only (`0600`/`0400`) permissions, zeroize on
//! drop via [`Secret`], and never appear in logs or error messages.

use core::fmt;
use core::net::IpAddr;
use core::time::Duration;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use carozo::{Secret, UriError, parse_absolute_uri};
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, HeaderName, HeaderValue, TE, USER_AGENT};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::Full;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;

use crate::admin_grpc::{GrpcCode, GrpcMethod, encode_unary_frame};
use crate::config::{TelemetryConfig, TelemetryProtocol};
use crate::file_mode::{ModeRefusal, PrivateFile, ReadError};
use crate::http2_transport::{
    AbortOnDrop, BodyCollectError, RootStorePolicy, TransportConfigError, build_h2_tls_connector,
    collect_bounded_body, verify_alpn_h2,
};
use crate::metrics::{MetricRoute, MetricSurface, Metrics};
use crate::proto_wire::ProtoWriter;

/// Canonical W3C Trace Context header name.
pub const TRACEPARENT_HEADER: &str = "traceparent";

/// Canonical OTLP/gRPC unary trace export path.
pub const OTLP_GRPC_PATH: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";

/// Default OTLP/HTTP Protobuf trace export path.
pub const OTLP_HTTP_PATH: &str = "/v1/traces";

/// Maximum spans flushed in one OTLP `ExportTraceServiceRequest` batch.
const BATCH_MAX_SPANS: usize = 128;

/// Maximum duration for one outbound OTLP export request.
const EXPORT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum duration allowed for final span flushing during graceful shutdown.
const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum response body size read from an OTLP collector (64 KiB).
const MAX_COLLECTOR_RESPONSE_BYTES: usize = 65_536;

/// `User-Agent` header sent on outbound OTLP export requests.
const OTLP_USER_AGENT: &str = concat!("persica/", env!("CARGO_PKG_VERSION"));

/// Correction message printed when `telemetry.authorization_header_file` has
/// shared permissions.
const MODE_CORRECTION: &str = "run chmod 600 or chmod 400 on the file";

/// Lowercase `grpc-status` header/trailer name checked on OTLP/gRPC replies.
const GRPC_STATUS_HEADER: HeaderName = HeaderName::from_static("grpc-status");

/// Parsed OTLP collector endpoint URL.
///
/// # Security invariant
///
/// Rejects non-`http(s)://` schemes, userinfo (`@`), whitespace, control
/// characters, query strings, fragments, port `0`, and non-loopback `http://`
/// hosts unless `allow_insecure_http` is `true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtlpEndpoint {
    /// `true` for `https://`, `false` for `http://`.
    pub scheme_https: bool,
    /// Lowercase DNS hostname, IPv4 address, or unbracketed IPv6 address.
    pub host: String,
    /// Explicit non-zero TCP port (`443` default for `https`, `80` for `http`).
    pub port: u16,
    /// Whether `host` is an IPv6 literal requiring brackets in `:authority`.
    pub is_ipv6: bool,
    /// Optional non-empty path component (empty when omitted or `/`).
    pub path: String,
}

impl OtlpEndpoint {
    /// Parses and validates an OTLP endpoint URL under the loopback cleartext
    /// guard.
    ///
    /// # Error Conditions
    ///
    /// Returns a static diagnostic string (carrying zero URL bytes) when `raw`
    /// is malformed or targets a non-loopback `http://` host while
    /// `allow_insecure_http` is `false`.
    pub fn parse(raw: &str, allow_insecure_http: bool) -> Result<Self, &'static str> {
        if raw.len() > 2_048 {
            return Err("the URL exceeds 2048 bytes");
        }
        let parsed = parse_absolute_uri(raw).map_err(|error| match error {
            UriError::Empty | UriError::NotAbsolute => {
                "the URL must use the https:// or http:// scheme"
            }
            UriError::ForbiddenByte => {
                "the URL must not contain whitespace, control bytes, query, or fragment"
            }
            UriError::UserInfo => "the URL authority must not be empty or carry userinfo",
            UriError::EmptyHost | UriError::MalformedHost => "the URL contains an invalid host",
            UriError::InvalidPort => "the URL contains an invalid port",
        })?;
        let (scheme_https, default_port) = match parsed.scheme() {
            "https" => (true, 443),
            "http" => (false, 80),
            _ => return Err("the URL must use the https:// or http:// scheme"),
        };
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err("the URL must not contain whitespace, control bytes, query, or fragment");
        }
        let host = parsed.unbracketed_host().to_ascii_lowercase();
        let port = parsed.port().unwrap_or(default_port);
        let is_ipv6 = parsed.ipv6().is_some();

        if ServerName::try_from(host.clone()).is_err() {
            return Err("the URL host is not a valid DNS name or IP address");
        }

        if !scheme_https && !allow_insecure_http && !is_loopback_host(&host) {
            return Err(
                "cleartext http:// OTLP endpoints are allowed only for loopback hosts unless telemetry.allow_insecure_http = true",
            );
        }

        let raw_path = parsed.path();
        let path = if raw_path.is_empty() || raw_path == "/" {
            String::new()
        } else {
            raw_path.to_owned()
        };

        Ok(Self {
            scheme_https,
            host,
            port,
            is_ipv6,
            path,
        })
    }

    fn authority(&self) -> String {
        let default_port = if self.scheme_https { 443 } else { 80 };
        if self.is_ipv6 {
            if self.port == default_port {
                format!("[{}]", self.host)
            } else {
                format!("[{}]:{}", self.host, self.port)
            }
        } else if self.port == default_port {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn scheme(&self) -> &'static str {
        if self.scheme_https { "https" } else { "http" }
    }

    fn target_path(&self, protocol: TelemetryProtocol) -> &str {
        match protocol {
            TelemetryProtocol::Grpc => OTLP_GRPC_PATH,
            TelemetryProtocol::Http => {
                if self.path.is_empty() {
                    OTLP_HTTP_PATH
                } else {
                    self.path.as_str()
                }
            }
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Parsed W3C Trace Context `traceparent` header value (version `00`).
///
/// # Security invariant
///
/// Both `trace_id` and `parent_span_id` are guaranteed non-zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceParent {
    /// 16-byte non-zero W3C trace identifier.
    pub trace_id: [u8; 16],
    /// 8-byte non-zero W3C parent span identifier.
    pub parent_span_id: [u8; 8],
    /// 8-bit W3C trace flags.
    pub trace_flags: u8,
}

/// Parses a W3C `traceparent` header using a strict bounded linear byte scan
/// (`00-<32-lowercase-hex>-<16-lowercase-hex>-<2-lowercase-hex>`).
///
/// Rejects wrong lengths, non-`00` versions, uppercase hex, bad separators,
/// and all-zero trace or parent span identifiers.
#[must_use]
pub fn parse_traceparent(raw: &str) -> Option<TraceParent> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 55 {
        return None;
    }
    if bytes[0] != b'0'
        || bytes[1] != b'0'
        || bytes[2] != b'-'
        || bytes[35] != b'-'
        || bytes[52] != b'-'
    {
        return None;
    }
    let mut trace_id = [0_u8; 16];
    decode_lower_hex(&bytes[3..35], &mut trace_id)?;
    if trace_id.iter().all(|&b| b == 0) {
        return None;
    }
    let mut parent_span_id = [0_u8; 8];
    decode_lower_hex(&bytes[36..52], &mut parent_span_id)?;
    if parent_span_id.iter().all(|&b| b == 0) {
        return None;
    }
    let mut flags = [0_u8; 1];
    decode_lower_hex(&bytes[53..55], &mut flags)?;
    Some(TraceParent {
        trace_id,
        parent_span_id,
        trace_flags: flags[0],
    })
}

fn decode_lower_hex(input: &[u8], out: &mut [u8]) -> Option<()> {
    if input.len() != out.len() * 2 {
        return None;
    }
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(input[idx * 2])?;
        let lo = hex_nibble(input[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(())
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Extracted incoming trace context for one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpanContext {
    /// 16-byte non-zero trace identifier (propagated or freshly minted).
    pub trace_id: [u8; 16],
    /// 8-byte non-zero span identifier freshly minted for this server span.
    pub span_id: [u8; 8],
    /// Optional 8-byte parent span identifier from a valid `traceparent` header.
    pub parent_span_id: Option<[u8; 8]>,
}

impl SpanContext {
    /// Extracts a valid W3C `traceparent` from `headers` or mints fresh
    /// non-zero trace and span IDs via `getrandom`.
    #[must_use]
    pub fn from_headers(headers: &HeaderMap) -> SpanContext {
        let parsed = {
            let mut values = headers.get_all(TRACEPARENT_HEADER).iter();
            match (values.next(), values.next()) {
                (Some(val), None) => val.to_str().ok().and_then(parse_traceparent),
                _ => None,
            }
        };
        let (trace_id, parent_span_id) = match parsed {
            Some(tp) => (tp.trace_id, Some(tp.parent_span_id)),
            None => (mint_non_zero_16(), None),
        };
        SpanContext {
            trace_id,
            span_id: mint_non_zero_8(),
            parent_span_id,
        }
    }
}

fn mint_non_zero_16() -> [u8; 16] {
    let mut id = [0_u8; 16];
    let _ = getrandom::fill(&mut id);
    if id.iter().all(|&b| b == 0) {
        id[15] = 1;
    }
    id
}

fn mint_non_zero_8() -> [u8; 8] {
    let mut id = [0_u8; 8];
    let _ = getrandom::fill(&mut id);
    if id.iter().all(|&b| b == 0) {
        id[7] = 1;
    }
    id
}

/// Closed non-secret attribute set attached to one exported server span.
///
/// # Security invariant
///
/// Every string field is a compile-time `'static` label; no caller-supplied
/// header, query string, path parameter, credential, token, cookie, or
/// principal name can ever be represented here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanAttributes {
    /// Public or administrative HTTP request span.
    Http {
        /// Listener surface (`"public"` or `"admin"`).
        surface: &'static str,
        /// Closed HTTP method label (`"GET"`, `"POST"`, `"PUT"`, `"DELETE"`, etc.).
        method: &'static str,
        /// Closed route label from [`MetricRoute::as_str`].
        route: &'static str,
        /// Numeric HTTP status code (`100..=599`).
        status_code: u16,
    },
    /// Administrative unary gRPC request span.
    Grpc {
        /// Listener surface (`"admin"`).
        surface: &'static str,
        /// Closed gRPC service name.
        service: &'static str,
        /// Closed gRPC method label from [`GrpcMethod::as_str`].
        method: &'static str,
        /// Numeric gRPC status code (`0..=16`).
        grpc_status_code: u8,
    },
}

/// One completed bounded server span awaiting OTLP batch export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpanRecord {
    /// Trace and span identifiers.
    pub context: SpanContext,
    /// Closed static span name.
    pub name: &'static str,
    /// Span start time in Unix epoch nanoseconds.
    pub start_time_unix_nano: u64,
    /// Span end time in Unix epoch nanoseconds (`>= start_time_unix_nano`).
    pub end_time_unix_nano: u64,
    /// Closed non-secret span attributes.
    pub attributes: SpanAttributes,
}

impl SpanRecord {
    /// Builds one HTTP server span record from closed route metadata.
    #[must_use]
    pub fn http(
        context: SpanContext,
        surface: MetricSurface,
        method: &Method,
        route: MetricRoute,
        status: StatusCode,
        start_time_unix_nano: u64,
        elapsed: Duration,
    ) -> SpanRecord {
        let elapsed_ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        SpanRecord {
            context,
            name: route.as_str(),
            start_time_unix_nano,
            end_time_unix_nano: start_time_unix_nano.saturating_add(elapsed_ns),
            attributes: SpanAttributes::Http {
                surface: surface.as_str(),
                method: closed_http_method(method),
                route: route.as_str(),
                status_code: status.as_u16(),
            },
        }
    }

    /// Builds one administrative gRPC server span record from closed method
    /// metadata.
    #[must_use]
    pub fn grpc(
        context: SpanContext,
        method: GrpcMethod,
        code: GrpcCode,
        start_time_unix_nano: u64,
        elapsed: Duration,
    ) -> SpanRecord {
        let elapsed_ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let service = match method {
            GrpcMethod::HealthCheck => "grpc.health.v1.Health",
            GrpcMethod::Unknown => "unknown",
            _ => "persica.admin.v1.AdminService",
        };
        SpanRecord {
            context,
            name: method.as_str(),
            start_time_unix_nano,
            end_time_unix_nano: start_time_unix_nano.saturating_add(elapsed_ns),
            attributes: SpanAttributes::Grpc {
                surface: MetricSurface::Admin.as_str(),
                service,
                method: method.as_str(),
                grpc_status_code: code as u8,
            },
        }
    }
}

/// Returns current wall-clock Unix epoch nanoseconds for OTLP span timestamps.
#[must_use]
pub fn unix_nanos_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

fn closed_http_method(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        Method::PATCH => "PATCH",
        _ => "OTHER",
    }
}

/// Encodes `spans` into a canonical Proto3
/// `opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest`.
///
/// # Security invariant
///
/// Uses [`ProtoWriter`] directly with zero reflection or dynamic strings; only
/// validated `service_name` and closed [`SpanRecord`] fields reach the wire.
#[must_use]
pub fn encode_export_trace_request(service_name: &str, spans: &[SpanRecord]) -> Vec<u8> {
    let mut root = ProtoWriter::with_capacity(spans.len().saturating_mul(160) + 128);
    // ExportTraceServiceRequest.resource_spans (field 1)
    root.write_message(1, |rs| {
        // ResourceSpans.resource (field 1)
        rs.write_message(1, |resource| {
            write_kv_string(resource, 1, "service.name", service_name);
            write_kv_string(resource, 1, "service.version", env!("CARGO_PKG_VERSION"));
        });
        // ResourceSpans.scope_spans (field 2)
        rs.write_message(2, |ss| {
            // ScopeSpans.scope (field 1) -> InstrumentationScope
            ss.write_message(1, |scope| {
                scope.write_string(1, "persica");
                scope.write_string(2, env!("CARGO_PKG_VERSION"));
            });
            // ScopeSpans.spans (field 2) -> repeated Span
            for span in spans {
                ss.write_message(2, |s| encode_span(s, span));
            }
        });
    });
    root.into_bytes()
}

fn encode_span(w: &mut ProtoWriter, span: &SpanRecord) {
    // bytes trace_id = 1
    w.write_bytes(1, &span.context.trace_id);
    // bytes span_id = 2
    w.write_bytes(2, &span.context.span_id);
    // bytes parent_span_id = 4
    if let Some(parent) = span.context.parent_span_id {
        w.write_bytes(4, &parent);
    }
    // string name = 5
    w.write_string(5, span.name);
    // SpanKind kind = 6 (SPAN_KIND_SERVER = 2)
    w.write_i32(6, 2);
    // fixed64 start_time_unix_nano = 7
    w.write_fixed64(7, span.start_time_unix_nano);
    // fixed64 end_time_unix_nano = 8
    w.write_fixed64(8, span.end_time_unix_nano);

    // repeated KeyValue attributes = 9; Status status = 15
    let is_error = match span.attributes {
        SpanAttributes::Http {
            surface,
            method,
            route,
            status_code,
        } => {
            write_kv_string(w, 9, "persica.surface", surface);
            write_kv_string(w, 9, "http.request.method", method);
            write_kv_string(w, 9, "http.route", route);
            write_kv_int(w, 9, "http.response.status_code", i64::from(status_code));
            status_code >= 500
        }
        SpanAttributes::Grpc {
            surface,
            service,
            method,
            grpc_status_code,
        } => {
            write_kv_string(w, 9, "persica.surface", surface);
            write_kv_string(w, 9, "rpc.service", service);
            write_kv_string(w, 9, "rpc.method", method);
            write_kv_int(w, 9, "rpc.grpc.status_code", i64::from(grpc_status_code));
            matches!(grpc_status_code, 4 | 12 | 13 | 14)
        }
    };

    if is_error {
        // Status { StatusCode code = 3; } -> STATUS_CODE_ERROR = 2
        w.write_message(15, |status| {
            status.write_i32(3, 2);
        });
    }
}

fn write_kv_string(w: &mut ProtoWriter, field_number: u32, key: &str, value: &str) {
    w.write_message(field_number, |kv| {
        kv.write_string(1, key);
        kv.write_message(2, |any| {
            any.write_string(1, value);
        });
    });
}

fn write_kv_int(w: &mut ProtoWriter, field_number: u32, key: &str, value: i64) {
    w.write_message(field_number, |kv| {
        kv.write_string(1, key);
        kv.write_message(2, |any| {
            // Explicit varint so 0 (such as grpc status code OK = 0) is encoded in AnyValue.int_value.
            any.write_varint_field(3, value as u64);
        });
    });
}

/// Startup failure returned when initializing [`TelemetryExporter`].
///
/// # Security invariant
///
/// Never embeds raw `Authorization` header bytes or certificate contents.
#[derive(Debug)]
pub enum TelemetryError {
    /// Configured `telemetry.otlp_endpoint` failed validation.
    InvalidEndpoint(&'static str),
    /// Configured `telemetry.ca_bundle` could not be read or parsed.
    CaBundle(String),
    /// Configured `telemetry.authorization_header_file` does not exist.
    AuthFileMissing {
        /// Configured path.
        path: PathBuf,
    },
    /// Configured `telemetry.authorization_header_file` could not be read.
    AuthFileUnreadable {
        /// Configured path.
        path: PathBuf,
        /// Underlying IO error.
        source: io::Error,
    },
    /// Configured `telemetry.authorization_header_file` grants group or world
    /// permissions.
    AuthFileSharedMode {
        /// Configured path.
        path: PathBuf,
        /// Observed octal permission bits.
        mode: u32,
    },
    /// The platform cannot report permissions for `authorization_header_file`.
    AuthFileUncheckedMode {
        /// Configured path.
        path: PathBuf,
    },
    /// The loaded `Authorization` header value is empty or contains illegal
    /// HTTP header bytes.
    AuthHeaderInvalid {
        /// Configured path.
        path: PathBuf,
    },
    /// Outbound TLS 1.3 client configuration failed.
    TlsConfig(String),
}

impl fmt::Display for TelemetryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TelemetryError::InvalidEndpoint(message) => {
                write!(formatter, "telemetry.otlp_endpoint: {message}")
            }
            TelemetryError::CaBundle(message) => write!(formatter, "{message}"),
            TelemetryError::AuthFileMissing { path } => write!(
                formatter,
                "{}: telemetry.authorization_header_file does not exist",
                path.display()
            ),
            TelemetryError::AuthFileUnreadable { path, source } => write!(
                formatter,
                "{}: cannot read telemetry.authorization_header_file: {source}",
                path.display()
            ),
            TelemetryError::AuthFileSharedMode { path, mode } => write!(
                formatter,
                "{}: telemetry.authorization_header_file is at mode {mode:04o}, which a second account can read; {MODE_CORRECTION}",
                path.display()
            ),
            TelemetryError::AuthFileUncheckedMode { path } => write!(
                formatter,
                "{}: the platform cannot report the mode of telemetry.authorization_header_file; {MODE_CORRECTION}",
                path.display()
            ),
            TelemetryError::AuthHeaderInvalid { path } => write!(
                formatter,
                "{}: telemetry.authorization_header_file is empty or contains forbidden HTTP header characters",
                path.display()
            ),
            TelemetryError::TlsConfig(message) => write!(formatter, "{message}"),
        }
    }
}

impl Error for TelemetryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            TelemetryError::AuthFileUnreadable { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Non-blocking bounded handle used by request handlers to enqueue OTLP spans.
///
/// # Security invariant
///
/// [`TelemetryExporter::record_span`] uses `try_send` exclusively and never
/// blocks request handlers or fails protocol responses.
#[derive(Clone)]
pub struct TelemetryExporter {
    sender: mpsc::Sender<SpanRecord>,
    metrics: Arc<Metrics>,
}

impl fmt::Debug for TelemetryExporter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TelemetryExporter(<bounded>)")
    }
}

/// Lifecycle handle for the background OTLP batch worker task.
#[derive(Debug)]
pub struct TelemetryHandle {
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl TelemetryHandle {
    /// Signals shutdown and waits up to 2 seconds for the worker to flush
    /// queued spans. If the timeout expires, the method aborts the worker.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let TelemetryHandle {
            shutdown: _,
            mut task,
        } = self;
        if tokio::time::timeout(SHUTDOWN_FLUSH_TIMEOUT, &mut task)
            .await
            .is_err()
        {
            task.abort();
            let _ = task.await;
        }
    }
}

impl TelemetryExporter {
    /// Validates `config`, loads optional `ca_bundle` and mode-`0600`/`0400`
    /// `authorization_header_file`, and spawns the bounded background OTLP
    /// batch worker.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TelemetryError`] when `otlp_endpoint`, `ca_bundle`, or
    /// `authorization_header_file` fails startup validation.
    pub fn start(
        config: &TelemetryConfig,
        metrics: Arc<Metrics>,
    ) -> Result<(TelemetryExporter, TelemetryHandle), TelemetryError> {
        let endpoint = OtlpEndpoint::parse(config.otlp_endpoint(), config.allow_insecure_http())
            .map_err(TelemetryError::InvalidEndpoint)?;
        let auth_header = match config.authorization_header_file() {
            Some(path) => Some(load_auth_header(path)?),
            None => None,
        };
        let tls_connector = if endpoint.scheme_https {
            Some(build_tls_connector(config.ca_bundle())?)
        } else {
            None
        };

        let (tx, rx) = mpsc::channel(config.max_queue_size());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let worker = BatchWorker {
            endpoint,
            protocol: config.protocol(),
            service_name: config.service_name().to_owned(),
            auth_header,
            tls_connector,
            export_interval: config.export_interval(),
            max_queue_size: config.max_queue_size(),
            metrics: Arc::clone(&metrics),
            connection: None,
        };
        let task = tokio::spawn(worker.run(rx, shutdown_rx));

        Ok((
            TelemetryExporter {
                sender: tx,
                metrics,
            },
            TelemetryHandle {
                shutdown: shutdown_tx,
                task,
            },
        ))
    }

    /// Enqueues one completed [`SpanRecord`] without blocking.
    ///
    /// When the bounded queue is full or shut down, drops the span and
    /// increments `persica_telemetry_dropped_spans_total`.
    pub fn record_span(&self, span: SpanRecord) {
        if self.sender.try_send(span).is_err() {
            self.metrics.record_telemetry_dropped_spans(1);
        }
    }
}

fn load_auth_header(path: &Path) -> Result<Secret<String>, TelemetryError> {
    let file = PrivateFile::open(path).map_err(|error| match error {
        ReadError::Missing => TelemetryError::AuthFileMissing {
            path: path.to_path_buf(),
        },
        ReadError::Unreadable(source) => TelemetryError::AuthFileUnreadable {
            path: path.to_path_buf(),
            source,
        },
    })?;
    file.refuse_shared_mode(false)
        .map_err(|refusal| match refusal {
            ModeRefusal::Shared { mode } => TelemetryError::AuthFileSharedMode {
                path: path.to_path_buf(),
                mode,
            },
            ModeRefusal::Unchecked => TelemetryError::AuthFileUncheckedMode {
                path: path.to_path_buf(),
            },
        })?;
    let trimmed = file.document().trim();
    if trimmed.is_empty() || HeaderValue::from_str(trimmed).is_err() {
        return Err(TelemetryError::AuthHeaderInvalid {
            path: path.to_path_buf(),
        });
    }
    Ok(Secret::new(trimmed.to_owned()))
}

fn build_tls_connector(ca_bundle: Option<&Path>) -> Result<TlsConnector, TelemetryError> {
    build_h2_tls_connector(RootStorePolicy::BundleOrWebPki(ca_bundle)).map_err(
        |error| match error {
            TransportConfigError::CaBundle(err) => {
                TelemetryError::CaBundle(err.display_with_label("telemetry.ca_bundle"))
            }
            TransportConfigError::Tls(err) => {
                TelemetryError::TlsConfig(format!("telemetry TLS client config failed: {err}"))
            }
        },
    )
}

struct BatchWorker {
    endpoint: OtlpEndpoint,
    protocol: TelemetryProtocol,
    service_name: String,
    auth_header: Option<Secret<String>>,
    tls_connector: Option<TlsConnector>,
    export_interval: Duration,
    max_queue_size: usize,
    metrics: Arc<Metrics>,
    connection: Option<(http2::SendRequest<Full<Bytes>>, AbortOnDrop)>,
}

impl BatchWorker {
    async fn run(
        mut self,
        mut rx: mpsc::Receiver<SpanRecord>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut batch = Vec::with_capacity(BATCH_MAX_SPANS);
        let mut ticker = tokio::time::interval(self.export_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate first tick so initial spans batch naturally.
        ticker.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    self.drain_and_flush(&mut rx, &mut batch).await;
                    return;
                }
                maybe_span = rx.recv() => {
                    match maybe_span {
                        Some(span) => {
                            batch.push(span);
                            if batch.len() >= BATCH_MAX_SPANS {
                                self.flush_batch(&mut batch, EXPORT_REQUEST_TIMEOUT).await;
                            }
                        }
                        None => {
                            if !batch.is_empty() {
                                self.flush_batch(&mut batch, SHUTDOWN_FLUSH_TIMEOUT).await;
                            }
                            return;
                        }
                    }
                }
                _ = ticker.tick() => {
                    if !batch.is_empty() {
                        self.flush_batch(&mut batch, EXPORT_REQUEST_TIMEOUT).await;
                    }
                }
            }
        }
    }

    async fn drain_and_flush(
        &mut self,
        rx: &mut mpsc::Receiver<SpanRecord>,
        batch: &mut Vec<SpanRecord>,
    ) {
        let deadline = tokio::time::Instant::now() + SHUTDOWN_FLUSH_TIMEOUT;
        let mut drained = 0_usize;
        while drained < self.max_queue_size {
            match rx.try_recv() {
                Ok(span) => {
                    drained += 1;
                    batch.push(span);
                    if batch.len() >= BATCH_MAX_SPANS {
                        let remaining =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            self.metrics
                                .record_telemetry_dropped_spans(batch.len() as u64);
                            batch.clear();
                            return;
                        }
                        self.flush_batch(batch, remaining).await;
                    }
                }
                Err(_) => break,
            }
        }
        if !batch.is_empty() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                self.metrics
                    .record_telemetry_dropped_spans(batch.len() as u64);
                batch.clear();
            } else {
                self.flush_batch(batch, remaining).await;
            }
        }
    }

    async fn flush_batch(&mut self, batch: &mut Vec<SpanRecord>, timeout: Duration) {
        let count = batch.len() as u64;
        if count == 0 {
            return;
        }
        let payload = encode_export_trace_request(&self.service_name, batch);
        batch.clear();

        if let Err(reason) = self.send_export(payload, timeout).await {
            self.connection = None;
            self.metrics.record_telemetry_dropped_spans(count);
            tracing::warn!(
                dropped = count,
                protocol = self.protocol.as_str(),
                reason,
                "OTLP trace batch export failed; dropped spans"
            );
        }
    }

    async fn ensure_connection(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<&mut http2::SendRequest<Full<Bytes>>, &'static str> {
        let needs_connect = match &mut self.connection {
            Some((sender, _)) => match tokio::time::timeout_at(deadline, sender.ready()).await {
                Ok(Ok(())) => false,
                Ok(Err(_)) => true,
                Err(_) => return Err("connect_timeout"),
            },
            None => true,
        };
        if needs_connect {
            self.connection = None;
            let tcp = tokio::time::timeout_at(
                deadline,
                TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port)),
            )
            .await
            .map_err(|_| "connect_timeout")?
            .map_err(|_| "connect_failed")?;

            let (sender, driver) = if let Some(connector) = self.tls_connector.as_ref() {
                let server_name = ServerName::try_from(self.endpoint.host.clone())
                    .map_err(|_| "invalid_server_name")?;
                let tls_stream =
                    tokio::time::timeout_at(deadline, connector.connect(server_name, tcp))
                        .await
                        .map_err(|_| "tls_timeout")?
                        .map_err(|_| "tls_handshake_failed")?;
                if !verify_alpn_h2(&tls_stream) {
                    return Err("h2_alpn_mismatch");
                }
                let (sender, conn) = tokio::time::timeout_at(
                    deadline,
                    http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream)),
                )
                .await
                .map_err(|_| "h2_timeout")?
                .map_err(|_| "h2_handshake_failed")?;
                let driver = AbortOnDrop::spawn(async move {
                    let _ = conn.await;
                });
                (sender, driver)
            } else {
                let (sender, conn) = tokio::time::timeout_at(
                    deadline,
                    http2::handshake(TokioExecutor::new(), TokioIo::new(tcp)),
                )
                .await
                .map_err(|_| "h2c_timeout")?
                .map_err(|_| "h2c_handshake_failed")?;
                let driver = AbortOnDrop::spawn(async move {
                    let _ = conn.await;
                });
                (sender, driver)
            };
            self.connection = Some((sender, driver));
        }
        Ok(&mut self.connection.as_mut().expect("connection initialized").0)
    }

    async fn send_export(
        &mut self,
        proto_payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<(), &'static str> {
        let deadline = tokio::time::Instant::now() + timeout;
        let authority = self.endpoint.authority();
        let target_path = self.endpoint.target_path(self.protocol);
        let uri = format!("{}://{authority}{target_path}", self.endpoint.scheme());

        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(HOST, authority)
            .header(USER_AGENT, OTLP_USER_AGENT);

        if let Some(auth) = self.auth_header.as_ref() {
            let value =
                HeaderValue::from_str(auth.expose().as_str()).map_err(|_| "invalid_auth_header")?;
            builder = builder.header(AUTHORIZATION, value);
        }

        let body_bytes = match self.protocol {
            TelemetryProtocol::Grpc => {
                builder = builder
                    .header(CONTENT_TYPE, "application/grpc")
                    .header(TE, "trailers");
                encode_unary_frame(&proto_payload)
            }
            TelemetryProtocol::Http => {
                builder = builder.header(CONTENT_TYPE, "application/x-protobuf");
                Bytes::from(proto_payload)
            }
        };

        let request = builder
            .body(Full::new(body_bytes))
            .map_err(|_| "request_build_failed")?;

        let sender = self.ensure_connection(deadline).await?;
        let response = tokio::time::timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| "export_timeout")?
            .map_err(|_| "export_request_failed")?;

        let status = response.status();
        let header_grpc_status = response
            .headers()
            .get(&GRPC_STATUS_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let collected = collect_bounded_body(
            response.into_body(),
            MAX_COLLECTOR_RESPONSE_BYTES,
            Some(deadline),
        )
        .await
        .map_err(|error| match error {
            BodyCollectError::TimedOut => "response_timeout",
            BodyCollectError::TooLarge => "response_too_large",
            BodyCollectError::Stream(_) => "response_read_failed",
        })?;
        let trailer_grpc_status = collected
            .trailers
            .as_ref()
            .and_then(|trailers| trailers.get(&GRPC_STATUS_HEADER))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        match self.protocol {
            TelemetryProtocol::Grpc => {
                if status != StatusCode::OK {
                    return Err("grpc_http_status_error");
                }
                let grpc_code = trailer_grpc_status.or(header_grpc_status);
                if let Some(code) = grpc_code
                    && code != "0"
                {
                    return Err("grpc_status_non_zero");
                }
                Ok(())
            }
            TelemetryProtocol::Http => {
                if status.is_success() {
                    Ok(())
                } else {
                    Err("http_status_error")
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent_parser_accepts_valid_and_rejects_malformed_or_zero_ids() {
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let parsed = parse_traceparent(valid).expect("valid W3C traceparent");
        assert_eq!(
            parsed.trace_id,
            [
                0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e,
                0x47, 0x36
            ]
        );
        assert_eq!(
            parsed.parent_span_id,
            [0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]
        );
        assert_eq!(parsed.trace_flags, 0x01);

        for bad in [
            "",
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            "00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01",
        ] {
            assert!(
                parse_traceparent(bad).is_none(),
                "expected invalid traceparent to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn otlp_endpoint_enforces_https_or_loopback_http_guard() {
        assert!(OtlpEndpoint::parse("https://otel.observability.svc:4317", false).is_ok());
        assert!(OtlpEndpoint::parse("http://127.0.0.1:4317", false).is_ok());
        assert!(OtlpEndpoint::parse("http://[::1]:4318", false).is_ok());
        assert!(OtlpEndpoint::parse("http://localhost:4318/v1/traces", false).is_ok());
        assert!(OtlpEndpoint::parse("http://otel.internal:4317", false).is_err());
        assert!(OtlpEndpoint::parse("http://10.0.0.8:4317", false).is_err());
        assert!(OtlpEndpoint::parse("http://otel.internal:4317", true).is_ok());
        assert!(OtlpEndpoint::parse("http://10.0.0.8:4317", true).is_ok());
        assert!(OtlpEndpoint::parse("https://user:pass@otel.internal:4317", false).is_err());
    }
}
