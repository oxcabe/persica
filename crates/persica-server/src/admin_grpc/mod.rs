//! Bounded unary gRPC-over-HTTP/2 transport adapter for the isolated `[admin]`
//! listener.
//!
//! Translates HTTP/2 `application/grpc` requests into [`AdminControl`]
//! operations using the zero-dependency linear Proto3 codec in
//! [`crate::proto_wire`]. Every RPC passes per-peer rate limiting and
//! constant-time Bearer token verification before touching any protocol frame
//! or domain state.
//!
//! # Security invariant
//!
//! Zero unauthenticated RPCs exist on the `[admin]` surface, including
//! `/grpc.health.v1.Health/Check`. Compression is unconditionally refused
//! before reading request bodies (`grpc-encoding` values other than
//! `"identity"` and compressed frame flags fail with `UNIMPLEMENTED`). Request
//! frames are bounded by [`crate::proto_wire::MAX_PROTO_BYTES`] and
//! [`MAX_GRPC_TIMEOUT`], strict Proto3 decoding rejects unknown fields and
//! duplicate singular fields, error metadata carries only percent-encoded
//! closed static ASCII codes, and zero CORS headers are ever emitted.

mod codec;
mod framing;
mod handlers;

use core::net::IpAddr;
use core::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use carozo::Timestamp;
use http::{HeaderMap, Method, Response};

pub(crate) use self::framing::is_grpc_request;
pub use self::framing::{
    GRPC_CONTENT_TYPE_PROTO, MAX_GRPC_TIMEOUT, decode_unary_frame, encode_unary_frame,
    parse_grpc_timeout, percent_encode_grpc_message,
};

use self::framing::{
    RpcError, error_reply, extract_timeout, ok_response, validate_content_type,
    validate_grpc_encoding, validate_te_header,
};
use crate::admin_control::AdminControl;
use crate::admin_service::{ResponseBody, extract_bearer_token};
use crate::proto_wire::ProtoError;
use crate::service::{BodyError, CloseSignal, collect_body};
use crate::telemetry::{self, SpanContext, SpanRecord, TelemetryExporter};

/// Closed set of gRPC status codes emitted by the administrative gRPC adapter.
///
/// # Security invariant
///
/// Restricts gRPC status codes to the exact numeric values defined by the gRPC
/// specification and provides a dense compile-time index for bounded Prometheus
/// metric arrays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GrpcCode {
    /// The RPC completed successfully (`0`).
    Ok = 0,
    /// Client supplied malformed framing, protobuf wire syntax, or domain
    /// fields (`3`).
    InvalidArgument = 3,
    /// Client call deadline or body read timeout expired (`4`).
    DeadlineExceeded = 4,
    /// Requested resource or health service name does not exist (`5`).
    NotFound = 5,
    /// Resource identifier already exists (`6`).
    AlreadyExists = 6,
    /// Per-peer quota or maximum message payload size was exceeded (`8`).
    ResourceExhausted = 8,
    /// Current resource lifecycle state forbids the requested mutation (`9`).
    FailedPrecondition = 9,
    /// Requested RPC method, encoding, or media subtype is unsupported (`12`).
    Unimplemented = 12,
    /// Internal server invariant failed (`13`).
    Internal = 13,
    /// Backing storage, key publication, or TLS bootstrap is unavailable
    /// (`14`).
    Unavailable = 14,
    /// Administrative Bearer authentication failed or was omitted (`16`).
    Unauthenticated = 16,
}

impl GrpcCode {
    /// Total number of closed [`GrpcCode`] variants.
    pub const COUNT: usize = 11;

    /// Ordered array of all closed [`GrpcCode`] variants for deterministic
    /// Prometheus exposition.
    pub const ALL: [GrpcCode; GrpcCode::COUNT] = [
        GrpcCode::Ok,
        GrpcCode::InvalidArgument,
        GrpcCode::DeadlineExceeded,
        GrpcCode::NotFound,
        GrpcCode::AlreadyExists,
        GrpcCode::ResourceExhausted,
        GrpcCode::FailedPrecondition,
        GrpcCode::Unimplemented,
        GrpcCode::Internal,
        GrpcCode::Unavailable,
        GrpcCode::Unauthenticated,
    ];

    /// Returns a dense zero-based array index in `0..GrpcCode::COUNT`.
    ///
    /// # Security invariant
    ///
    /// Guaranteed in-bounds for `[T; GrpcCode::COUNT]` arrays.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            GrpcCode::Ok => 0,
            GrpcCode::InvalidArgument => 1,
            GrpcCode::DeadlineExceeded => 2,
            GrpcCode::NotFound => 3,
            GrpcCode::AlreadyExists => 4,
            GrpcCode::ResourceExhausted => 5,
            GrpcCode::FailedPrecondition => 6,
            GrpcCode::Unimplemented => 7,
            GrpcCode::Internal => 8,
            GrpcCode::Unavailable => 9,
            GrpcCode::Unauthenticated => 10,
        }
    }

    /// Returns the decimal wire string sent in the `grpc-status` header or
    /// trailer.
    ///
    /// # Security invariant
    ///
    /// Always returns a compile-time static ASCII digit string.
    #[must_use]
    pub const fn numeric_str(self) -> &'static str {
        match self {
            GrpcCode::Ok => "0",
            GrpcCode::InvalidArgument => "3",
            GrpcCode::DeadlineExceeded => "4",
            GrpcCode::NotFound => "5",
            GrpcCode::AlreadyExists => "6",
            GrpcCode::ResourceExhausted => "8",
            GrpcCode::FailedPrecondition => "9",
            GrpcCode::Unimplemented => "12",
            GrpcCode::Internal => "13",
            GrpcCode::Unavailable => "14",
            GrpcCode::Unauthenticated => "16",
        }
    }

    /// Returns the closed lowercase Prometheus `code` label value.
    ///
    /// # Security invariant
    ///
    /// Always returns a compile-time static snake-case label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            GrpcCode::Ok => "ok",
            GrpcCode::InvalidArgument => "invalid_argument",
            GrpcCode::DeadlineExceeded => "deadline_exceeded",
            GrpcCode::NotFound => "not_found",
            GrpcCode::AlreadyExists => "already_exists",
            GrpcCode::ResourceExhausted => "resource_exhausted",
            GrpcCode::FailedPrecondition => "failed_precondition",
            GrpcCode::Unimplemented => "unimplemented",
            GrpcCode::Internal => "internal",
            GrpcCode::Unavailable => "unavailable",
            GrpcCode::Unauthenticated => "unauthenticated",
        }
    }
}

/// Closed set of administrative gRPC unary methods served on the isolated
/// `[admin]` listener.
///
/// # Security invariant
///
/// Unknown HTTP/2 paths collapse into [`GrpcMethod::Unknown`] so attacker
/// path probes cannot create unbounded Prometheus metric series.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum GrpcMethod {
    /// `/grpc.health.v1.Health/Check`
    HealthCheck = 0,
    /// `/persica.admin.v1.AdminService/CreateClient`
    CreateClient = 1,
    /// `/persica.admin.v1.AdminService/PutClient`
    PutClient = 2,
    /// `/persica.admin.v1.AdminService/GetClient`
    GetClient = 3,
    /// `/persica.admin.v1.AdminService/ListClients`
    ListClients = 4,
    /// `/persica.admin.v1.AdminService/DeleteClient`
    DeleteClient = 5,
    /// `/persica.admin.v1.AdminService/UpdateClientJwks`
    UpdateClientJwks = 6,
    /// `/persica.admin.v1.AdminService/CreatePrincipal`
    CreatePrincipal = 7,
    /// `/persica.admin.v1.AdminService/PutPrincipal`
    PutPrincipal = 8,
    /// `/persica.admin.v1.AdminService/GetPrincipal`
    GetPrincipal = 9,
    /// `/persica.admin.v1.AdminService/ListPrincipals`
    ListPrincipals = 10,
    /// `/persica.admin.v1.AdminService/DeletePrincipal`
    DeletePrincipal = 11,
    /// `/persica.admin.v1.AdminService/ListPrincipalFactors`
    ListPrincipalFactors = 12,
    /// `/persica.admin.v1.AdminService/DeletePrincipalPasskey`
    DeletePrincipalPasskey = 13,
    /// `/persica.admin.v1.AdminService/DeletePrincipalTotp`
    DeletePrincipalTotp = 14,
    /// `/persica.admin.v1.AdminService/ClearLockout`
    ClearLockout = 15,
    /// `/persica.admin.v1.AdminService/ListKeys`
    ListKeys = 16,
    /// `/persica.admin.v1.AdminService/StageKey`
    StageKey = 17,
    /// `/persica.admin.v1.AdminService/PromoteKey`
    PromoteKey = 18,
    /// `/persica.admin.v1.AdminService/RetireKey`
    RetireKey = 19,
    /// `/persica.admin.v1.AdminService/QueryAudit`
    QueryAudit = 20,
    /// `/persica.admin.v1.AdminService/GetTlsCertificate`
    GetTlsCertificate = 21,
    /// `/persica.admin.v1.AdminService/ReloadTlsCertificate`
    ReloadTlsCertificate = 22,
    /// `/persica.admin.v1.AdminService/SetClientStatus`
    SetClientStatus = 23,
    /// `/persica.admin.v1.AdminService/CreateTrustedIssuer`
    CreateTrustedIssuer = 24,
    /// `/persica.admin.v1.AdminService/PutTrustedIssuer`
    PutTrustedIssuer = 25,
    /// `/persica.admin.v1.AdminService/GetTrustedIssuer`
    GetTrustedIssuer = 26,
    /// `/persica.admin.v1.AdminService/ListTrustedIssuers`
    ListTrustedIssuers = 27,
    /// `/persica.admin.v1.AdminService/DeleteTrustedIssuer`
    DeleteTrustedIssuer = 28,
    /// Any unmatched gRPC path (such as reflection or `Health/Watch`).
    Unknown = 29,
}

impl GrpcMethod {
    /// Total number of closed [`GrpcMethod`] variants.
    pub const COUNT: usize = 30;

    /// Ordered array of all closed [`GrpcMethod`] variants for deterministic
    /// Prometheus exposition.
    pub const ALL: [GrpcMethod; GrpcMethod::COUNT] = [
        GrpcMethod::HealthCheck,
        GrpcMethod::CreateClient,
        GrpcMethod::PutClient,
        GrpcMethod::GetClient,
        GrpcMethod::ListClients,
        GrpcMethod::DeleteClient,
        GrpcMethod::UpdateClientJwks,
        GrpcMethod::CreatePrincipal,
        GrpcMethod::PutPrincipal,
        GrpcMethod::GetPrincipal,
        GrpcMethod::ListPrincipals,
        GrpcMethod::DeletePrincipal,
        GrpcMethod::ListPrincipalFactors,
        GrpcMethod::DeletePrincipalPasskey,
        GrpcMethod::DeletePrincipalTotp,
        GrpcMethod::ClearLockout,
        GrpcMethod::ListKeys,
        GrpcMethod::StageKey,
        GrpcMethod::PromoteKey,
        GrpcMethod::RetireKey,
        GrpcMethod::QueryAudit,
        GrpcMethod::GetTlsCertificate,
        GrpcMethod::ReloadTlsCertificate,
        GrpcMethod::SetClientStatus,
        GrpcMethod::CreateTrustedIssuer,
        GrpcMethod::PutTrustedIssuer,
        GrpcMethod::GetTrustedIssuer,
        GrpcMethod::ListTrustedIssuers,
        GrpcMethod::DeleteTrustedIssuer,
        GrpcMethod::Unknown,
    ];

    /// Resolves an exact HTTP/2 `:path` into a closed [`GrpcMethod`].
    ///
    /// # Security invariant
    ///
    /// Performs exact byte-for-byte matching with zero normalization so path
    /// variants, trailing slashes, and reflection probes map to
    /// [`GrpcMethod::Unknown`].
    #[must_use]
    pub fn from_path(path: &str) -> GrpcMethod {
        match path {
            "/grpc.health.v1.Health/Check" => GrpcMethod::HealthCheck,
            "/persica.admin.v1.AdminService/CreateClient" => GrpcMethod::CreateClient,
            "/persica.admin.v1.AdminService/PutClient" => GrpcMethod::PutClient,
            "/persica.admin.v1.AdminService/GetClient" => GrpcMethod::GetClient,
            "/persica.admin.v1.AdminService/ListClients" => GrpcMethod::ListClients,
            "/persica.admin.v1.AdminService/DeleteClient" => GrpcMethod::DeleteClient,
            "/persica.admin.v1.AdminService/UpdateClientJwks" => GrpcMethod::UpdateClientJwks,
            "/persica.admin.v1.AdminService/SetClientStatus" => GrpcMethod::SetClientStatus,
            "/persica.admin.v1.AdminService/CreateTrustedIssuer" => GrpcMethod::CreateTrustedIssuer,
            "/persica.admin.v1.AdminService/PutTrustedIssuer" => GrpcMethod::PutTrustedIssuer,
            "/persica.admin.v1.AdminService/GetTrustedIssuer" => GrpcMethod::GetTrustedIssuer,
            "/persica.admin.v1.AdminService/ListTrustedIssuers" => GrpcMethod::ListTrustedIssuers,
            "/persica.admin.v1.AdminService/DeleteTrustedIssuer" => GrpcMethod::DeleteTrustedIssuer,
            "/persica.admin.v1.AdminService/CreatePrincipal" => GrpcMethod::CreatePrincipal,
            "/persica.admin.v1.AdminService/PutPrincipal" => GrpcMethod::PutPrincipal,
            "/persica.admin.v1.AdminService/GetPrincipal" => GrpcMethod::GetPrincipal,
            "/persica.admin.v1.AdminService/ListPrincipals" => GrpcMethod::ListPrincipals,
            "/persica.admin.v1.AdminService/DeletePrincipal" => GrpcMethod::DeletePrincipal,
            "/persica.admin.v1.AdminService/ListPrincipalFactors" => {
                GrpcMethod::ListPrincipalFactors
            }
            "/persica.admin.v1.AdminService/DeletePrincipalPasskey" => {
                GrpcMethod::DeletePrincipalPasskey
            }
            "/persica.admin.v1.AdminService/DeletePrincipalTotp" => GrpcMethod::DeletePrincipalTotp,
            "/persica.admin.v1.AdminService/ClearLockout" => GrpcMethod::ClearLockout,
            "/persica.admin.v1.AdminService/ListKeys" => GrpcMethod::ListKeys,
            "/persica.admin.v1.AdminService/StageKey" => GrpcMethod::StageKey,
            "/persica.admin.v1.AdminService/PromoteKey" => GrpcMethod::PromoteKey,
            "/persica.admin.v1.AdminService/RetireKey" => GrpcMethod::RetireKey,
            "/persica.admin.v1.AdminService/QueryAudit" => GrpcMethod::QueryAudit,
            "/persica.admin.v1.AdminService/GetTlsCertificate" => GrpcMethod::GetTlsCertificate,
            "/persica.admin.v1.AdminService/ReloadTlsCertificate" => {
                GrpcMethod::ReloadTlsCertificate
            }
            _ => GrpcMethod::Unknown,
        }
    }

    /// Returns a dense zero-based array index in `0..GrpcMethod::COUNT`.
    ///
    /// # Security invariant
    ///
    /// Guaranteed in-bounds for `[T; GrpcMethod::COUNT]` arrays.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Returns the closed lowercase Prometheus `method` label value.
    ///
    /// # Security invariant
    ///
    /// Always returns a compile-time static snake-case label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            GrpcMethod::HealthCheck => "health_check",
            GrpcMethod::CreateClient => "create_client",
            GrpcMethod::PutClient => "put_client",
            GrpcMethod::GetClient => "get_client",
            GrpcMethod::ListClients => "list_clients",
            GrpcMethod::DeleteClient => "delete_client",
            GrpcMethod::UpdateClientJwks => "update_client_jwks",
            GrpcMethod::SetClientStatus => "set_client_status",
            GrpcMethod::CreateTrustedIssuer => "create_trusted_issuer",
            GrpcMethod::PutTrustedIssuer => "put_trusted_issuer",
            GrpcMethod::GetTrustedIssuer => "get_trusted_issuer",
            GrpcMethod::ListTrustedIssuers => "list_trusted_issuers",
            GrpcMethod::DeleteTrustedIssuer => "delete_trusted_issuer",
            GrpcMethod::CreatePrincipal => "create_principal",
            GrpcMethod::PutPrincipal => "put_principal",
            GrpcMethod::GetPrincipal => "get_principal",
            GrpcMethod::ListPrincipals => "list_principals",
            GrpcMethod::DeletePrincipal => "delete_principal",
            GrpcMethod::ListPrincipalFactors => "list_principal_factors",
            GrpcMethod::DeletePrincipalPasskey => "delete_principal_passkey",
            GrpcMethod::DeletePrincipalTotp => "delete_principal_totp",
            GrpcMethod::ClearLockout => "clear_lockout",
            GrpcMethod::ListKeys => "list_keys",
            GrpcMethod::StageKey => "stage_key",
            GrpcMethod::PromoteKey => "promote_key",
            GrpcMethod::RetireKey => "retire_key",
            GrpcMethod::QueryAudit => "query_audit",
            GrpcMethod::GetTlsCertificate => "get_tls_certificate",
            GrpcMethod::ReloadTlsCertificate => "reload_tls_certificate",
            GrpcMethod::Unknown => "unknown",
        }
    }
}

/// Handles one incoming unary administrative gRPC request on the isolated
/// `[admin]` listener.
///
/// # Security invariant
///
/// Enforces per-peer rate limiting and constant-time Bearer token verification
/// via [`AdminControl::authorize`] for every RPC path, refuses compression
/// before reading request bytes, enforces [`MAX_GRPC_TIMEOUT`] and
/// [`crate::proto_wire::MAX_PROTO_BYTES`], raises `close` when a stalled
/// request body reaches the server body read deadline while preserving
/// multiplexed connections on shorter client `grpc-timeout` budgets, emits zero
/// CORS headers, and records closed-label Prometheus metrics on every exit
/// path.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle<B>(
    control: &AdminControl,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: B,
    peer_ip: IpAddr,
    close: &CloseSignal,
    body_read_timeout: Duration,
    now: Timestamp,
    telemetry: Option<&TelemetryExporter>,
) -> Response<ResponseBody>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let started = Instant::now();
    let span_start = telemetry.map(|_| {
        (
            SpanContext::from_headers(headers),
            telemetry::unix_nanos_now(),
        )
    });
    let grpc_method = GrpcMethod::from_path(path);
    let (code, response) = handle_inner(
        control,
        grpc_method,
        method,
        headers,
        body,
        peer_ip,
        close,
        body_read_timeout,
        now,
    )
    .await;
    let elapsed = started.elapsed();
    control
        .metrics()
        .record_grpc_request(grpc_method, code, elapsed);
    if let (Some(exporter), Some((ctx, start_ns))) = (telemetry, span_start) {
        exporter.record_span(SpanRecord::grpc(ctx, grpc_method, code, start_ns, elapsed));
    }
    response
}

#[allow(clippy::too_many_arguments)]
async fn handle_inner<B>(
    control: &AdminControl,
    grpc_method: GrpcMethod,
    http_method: &Method,
    headers: &HeaderMap,
    body: B,
    peer_ip: IpAddr,
    close: &CloseSignal,
    body_read_timeout: Duration,
    now: Timestamp,
) -> (GrpcCode, Response<ResponseBody>)
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    // Enforce per-peer rate limit and constant-time Bearer auth before any
    // header or body processing so zero unauthenticated gRPC surface exists.
    let bearer = extract_bearer_token(headers);
    if let Err(error) = control.authorize(peer_ip, bearer.as_ref(), now).await {
        return error_reply(RpcError::from_admin(error));
    }

    if http_method != Method::POST {
        return error_reply(RpcError::status(
            GrpcCode::InvalidArgument,
            "invalid_http_method",
        ));
    }

    if let Err(error) = validate_content_type(headers) {
        return error_reply(error);
    }

    if let Err(error) = validate_te_header(headers) {
        return error_reply(error);
    }

    // Refuse compressed encodings before reading any request body bytes.
    if let Err(error) = validate_grpc_encoding(headers) {
        return error_reply(error);
    }

    let timeout_budget = match extract_timeout(headers, body_read_timeout) {
        Ok(budget) => budget,
        Err(error) => return error_reply(error),
    };
    if timeout_budget.effective.is_zero() {
        return error_reply(RpcError::status(
            GrpcCode::DeadlineExceeded,
            "deadline_exceeded",
        ));
    }

    if grpc_method == GrpcMethod::Unknown {
        return error_reply(RpcError::status(GrpcCode::Unimplemented, "unimplemented"));
    }

    let deadline = Instant::now() + timeout_budget.effective;
    let body_bytes = match collect_body(body, timeout_budget.effective).await {
        Ok(bytes) => bytes,
        Err(BodyError::TooLarge) => {
            return error_reply(RpcError::status(
                GrpcCode::ResourceExhausted,
                "payload_too_large",
            ));
        }
        Err(BodyError::Timeout) => {
            if timeout_budget.close_on_body_timeout {
                close.raise();
            }
            return error_reply(RpcError::status(
                GrpcCode::DeadlineExceeded,
                "deadline_exceeded",
            ));
        }
        Err(BodyError::Unreadable) => {
            return error_reply(RpcError::status(
                GrpcCode::InvalidArgument,
                "unreadable_request_body",
            ));
        }
    };

    let payload = match decode_unary_frame(&body_bytes) {
        Ok(payload) => payload,
        Err((code, message)) => return error_reply(RpcError::status(code, message)),
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return error_reply(RpcError::status(
            GrpcCode::DeadlineExceeded,
            "deadline_exceeded",
        ));
    }

    match tokio::time::timeout(
        remaining,
        handlers::dispatch_rpc(control, grpc_method, payload, now),
    )
    .await
    {
        Err(_) => error_reply(RpcError::status(
            GrpcCode::DeadlineExceeded,
            "deadline_exceeded",
        )),
        Ok(Ok(response_bytes)) => (GrpcCode::Ok, ok_response(&response_bytes)),
        Ok(Err(error)) => error_reply(error),
    }
}

/// Exercises the strict Proto3 request decoder for `method` against raw
/// `payload` bytes without invoking storage or authentication.
///
/// # Security invariant
///
/// Runs the exact bounded wire decoders used on live HTTP/2 requests so
/// deterministic fuzz harnesses verify panic freedom, size caps, field limits,
/// unknown-field rejection, duplicate-field rejection, and UTF-8 enforcement
/// across every administrative RPC method.
///
/// # Error Conditions
///
/// Returns [`ProtoError`] when `payload` violates Proto3 wire syntax or schema
/// constraints for `method`, or [`ProtoError::UnknownField`] when `method` is
/// [`GrpcMethod::Unknown`].
pub fn fuzz_decode_request(method: GrpcMethod, payload: &[u8]) -> Result<(), ProtoError> {
    match method {
        GrpcMethod::HealthCheck
        | GrpcMethod::GetClient
        | GrpcMethod::DeleteClient
        | GrpcMethod::GetTrustedIssuer
        | GrpcMethod::DeleteTrustedIssuer
        | GrpcMethod::GetPrincipal
        | GrpcMethod::DeletePrincipal
        | GrpcMethod::ListPrincipalFactors
        | GrpcMethod::DeletePrincipalTotp
        | GrpcMethod::ClearLockout
        | GrpcMethod::StageKey
        | GrpcMethod::PromoteKey
        | GrpcMethod::RetireKey => codec::decode_single_string_request(payload).map(|_| ()),
        GrpcMethod::CreateClient | GrpcMethod::PutClient => {
            codec::clients::decode_create_client_request(payload).map(|_| ())
        }
        GrpcMethod::SetClientStatus => {
            codec::clients::decode_set_client_status_request(payload).map(|_| ())
        }
        GrpcMethod::CreateTrustedIssuer | GrpcMethod::PutTrustedIssuer => {
            codec::federation::decode_trusted_issuer_request(payload).map(|_| ())
        }
        GrpcMethod::ListClients | GrpcMethod::ListTrustedIssuers | GrpcMethod::ListPrincipals => {
            codec::decode_list_request(payload).map(|_| ())
        }
        GrpcMethod::UpdateClientJwks | GrpcMethod::DeletePrincipalPasskey => {
            codec::decode_two_string_request(payload).map(|_| ())
        }
        GrpcMethod::CreatePrincipal | GrpcMethod::PutPrincipal => {
            codec::principals::decode_principal_request(payload).map(|_| ())
        }
        GrpcMethod::ListKeys | GrpcMethod::GetTlsCertificate | GrpcMethod::ReloadTlsCertificate => {
            codec::decode_empty_request(payload)
        }
        GrpcMethod::QueryAudit => codec::ops::decode_query_audit_request(payload).map(|_| ()),
        GrpcMethod::Unknown => Err(ProtoError::UnknownField),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto_wire::ProtoWriter;

    #[test]
    fn grpc_method_and_code_indices_are_dense_and_unique() {
        for (expected, method) in GrpcMethod::ALL.iter().enumerate() {
            assert_eq!(method.index(), expected);
        }
        for (expected, code) in GrpcCode::ALL.iter().enumerate() {
            assert_eq!(code.index(), expected);
        }
        assert_eq!(
            GrpcMethod::from_path("/grpc.health.v1.Health/Check"),
            GrpcMethod::HealthCheck
        );
        assert_eq!(
            GrpcMethod::from_path("/persica.admin.v1.AdminService/ListKeys"),
            GrpcMethod::ListKeys
        );
        assert_eq!(
            GrpcMethod::from_path("/grpc.health.v1.Health/Watch"),
            GrpcMethod::Unknown
        );
        assert_eq!(
            GrpcMethod::from_path("/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"),
            GrpcMethod::Unknown
        );
    }

    #[test]
    fn fuzz_decode_request_rejects_unknown_fields_across_all_methods() {
        let mut unknown = ProtoWriter::new();
        unknown.write_u32(99, 1);
        for method in GrpcMethod::ALL {
            assert_eq!(
                fuzz_decode_request(method, unknown.as_slice()),
                Err(ProtoError::UnknownField),
                "method {method:?} must reject unknown field 99"
            );
        }
    }
}
