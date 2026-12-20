//! Pure HTTP/2 and unary gRPC framing helpers for the administrative listener.
//!
//! Owns gRPC header validation, `grpc-timeout` parsing, `grpc-message`
//! percent-encoding, length-prefixed unary frame encoding and decoding, and
//! HTTP/2 trailer and `Trailers-Only` response construction.
//!
//! # Security invariant
//!
//! Refuses compressed requests before body collection, clamps every incoming
//! `grpc-timeout` header to [`MAX_GRPC_TIMEOUT`], rejects frames exceeding
//! [`MAX_PROTO_BYTES`] or carrying trailing bytes, and emits only
//! percent-encoded static ASCII codes with zero CORS headers.

use core::time::Duration;

use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue, PRAGMA, RETRY_AFTER, TE,
    X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, Response, StatusCode};

use super::GrpcCode;
use crate::admin_control::AdminError;
use crate::admin_service::ResponseBody;
use crate::http_util;
use crate::pages::NOSNIFF;
use crate::proto_wire::{MAX_PROTO_BYTES, ProtoError};

/// Canonical gRPC Protobuf media type emitted on every gRPC response.
pub const GRPC_CONTENT_TYPE_PROTO: &str = "application/grpc+proto";

/// Upper bound applied to every incoming `grpc-timeout` header.
pub const MAX_GRPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Length of the fixed gRPC unary length-prefixed message header, in bytes.
const GRPC_FRAME_HEADER_LEN: usize = 5;

/// Lowercase HTTP/2 header name for gRPC request payload encoding.
const GRPC_ENCODING_HEADER: HeaderName = HeaderName::from_static("grpc-encoding");

/// Lowercase HTTP/2 header name advertising accepted gRPC payload encodings.
const GRPC_ACCEPT_ENCODING_HEADER: HeaderName = HeaderName::from_static("grpc-accept-encoding");

/// Lowercase HTTP/2 header name carrying the client call timeout.
const GRPC_TIMEOUT_HEADER: HeaderName = HeaderName::from_static("grpc-timeout");

/// Lowercase HTTP/2 trailer and `Trailers-Only` header carrying the gRPC status
/// code.
const GRPC_STATUS_HEADER: HeaderName = HeaderName::from_static("grpc-status");

/// Lowercase HTTP/2 trailer and `Trailers-Only` header carrying the
/// percent-encoded static ASCII status message.
const GRPC_MESSAGE_HEADER: HeaderName = HeaderName::from_static("grpc-message");

/// Internal error returned by framing, timeout, and RPC handler helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RpcError {
    pub(super) code: GrpcCode,
    pub(super) message: &'static str,
    pub(super) retry_after_secs: Option<u64>,
}

impl RpcError {
    pub(super) const fn status(code: GrpcCode, message: &'static str) -> RpcError {
        RpcError {
            code,
            message,
            retry_after_secs: None,
        }
    }

    pub(super) const fn from_proto(error: ProtoError) -> RpcError {
        let code = match error {
            ProtoError::TooLarge => GrpcCode::ResourceExhausted,
            _ => GrpcCode::InvalidArgument,
        };
        RpcError::status(code, error.code())
    }

    pub(super) const fn from_admin(error: AdminError) -> RpcError {
        let code = match error {
            AdminError::RateLimited { .. } | AdminError::PayloadTooLarge => {
                GrpcCode::ResourceExhausted
            }
            AdminError::Unauthorized => GrpcCode::Unauthenticated,
            AdminError::InvalidArgument(_) => GrpcCode::InvalidArgument,
            AdminError::NotFound => GrpcCode::NotFound,
            AdminError::AlreadyExists => GrpcCode::AlreadyExists,
            AdminError::FailedPrecondition(_) => GrpcCode::FailedPrecondition,
            AdminError::Unavailable(_) => GrpcCode::Unavailable,
        };
        let retry_after_secs = match error {
            AdminError::RateLimited { retry_after_secs } => {
                if retry_after_secs == 0 {
                    Some(1)
                } else {
                    Some(retry_after_secs)
                }
            }
            _ => None,
        };
        RpcError {
            code,
            message: error.code(),
            retry_after_secs,
        }
    }
}

/// Reports whether `headers` carries a gRPC `Content-Type` header (`application/grpc`
/// or `application/grpc+*`).
///
/// # Security invariant
///
/// Performs a bounded linear prefix check without allocating so non-gRPC REST
/// requests never enter the gRPC adapter.
#[must_use]
pub(crate) fn is_grpc_request(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_TYPE).iter().any(|value| {
        let Ok(raw) = value.to_str() else {
            return false;
        };
        let media_type = raw.split(';').next().unwrap_or("").trim();
        let bytes = media_type.as_bytes();
        let prefix = b"application/grpc";
        if bytes.len() < prefix.len() {
            return false;
        }
        bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
            && (bytes.len() == prefix.len() || bytes[prefix.len()] == b'+')
    })
}

/// Parses one `grpc-timeout` header value using a bounded linear scanner.
///
/// Accepts 1 to 8 ASCII digits followed by one unit character (`H`, `M`, `S`,
/// `m`, `u`, or `n`) and clamps the resulting duration to [`MAX_GRPC_TIMEOUT`].
///
/// # Security invariant
///
/// Rejects whitespace, empty values, values exceeding 8 digits, non-ASCII
/// bytes, and unknown unit suffixes with zero heap allocation and zero
/// arithmetic overflow. Returns `None` when `raw` violates the gRPC over
/// HTTP/2 timeout syntax.
#[must_use]
pub fn parse_grpc_timeout(raw: &str) -> Option<Duration> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes.len() > 9 {
        return None;
    }
    let unit = bytes[bytes.len() - 1];
    let digits = &bytes[..bytes.len() - 1];
    let mut amount: u64 = 0;
    for &byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        amount = amount * 10 + u64::from(byte - b'0');
    }
    let duration = match unit {
        b'H' => Duration::from_secs(amount.saturating_mul(3_600)),
        b'M' => Duration::from_secs(amount.saturating_mul(60)),
        b'S' => Duration::from_secs(amount),
        b'm' => Duration::from_millis(amount),
        b'u' => Duration::from_micros(amount),
        b'n' => Duration::from_nanos(amount),
        _ => return None,
    };
    Some(duration.min(MAX_GRPC_TIMEOUT))
}

/// Percent-encodes `message` according to the gRPC over HTTP/2 `grpc-message`
/// grammar (RFC 3986 percent-encoding for bytes outside `0x20..=0x7E` or `%`).
///
/// # Security invariant
///
/// Guarantees that the returned string contains only safe visible ASCII header
/// bytes so `HeaderValue::from_str` never fails and control characters cannot
/// inject header framing.
#[must_use]
pub fn percent_encode_grpc_message(message: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(message.len());
    for byte in message.bytes() {
        if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// Decodes one exact uncompressed unary gRPC length-prefixed frame.
///
/// # Security invariant
///
/// Refuses frames shorter than 5 bytes, compressed flags (`1` ->
/// `UNIMPLEMENTED`, `> 1` -> `INVALID_ARGUMENT`), lengths exceeding
/// [`MAX_PROTO_BYTES`], truncated frames, and trailing bytes or second frames
/// with zero heap allocation.
///
/// # Error Conditions
///
/// Returns `(GrpcCode, &'static str)` describing the exact wire framing
/// refusal.
pub fn decode_unary_frame(bytes: &[u8]) -> Result<&[u8], (GrpcCode, &'static str)> {
    if bytes.len() < GRPC_FRAME_HEADER_LEN {
        return Err((GrpcCode::InvalidArgument, "truncated_grpc_frame"));
    }
    match bytes[0] {
        0 => {}
        1 => return Err((GrpcCode::Unimplemented, "compressed_frame_unsupported")),
        _ => return Err((GrpcCode::InvalidArgument, "invalid_grpc_frame_flag")),
    }
    let declared_len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if declared_len > MAX_PROTO_BYTES {
        return Err((GrpcCode::ResourceExhausted, "payload_too_large"));
    }
    let expected_total = GRPC_FRAME_HEADER_LEN
        .checked_add(declared_len)
        .ok_or((GrpcCode::InvalidArgument, "invalid_grpc_frame_length"))?;
    if bytes.len() != expected_total {
        return Err((GrpcCode::InvalidArgument, "invalid_grpc_frame_length"));
    }
    Ok(&bytes[GRPC_FRAME_HEADER_LEN..])
}

/// Encodes one uncompressed unary gRPC length-prefixed frame carrying
/// `payload`.
///
/// # Security invariant
///
/// Always emits compression flag `0` followed by the exact big-endian 32-bit
/// byte length of `payload`.
#[must_use]
pub fn encode_unary_frame(payload: &[u8]) -> Bytes {
    let mut frame = Vec::with_capacity(GRPC_FRAME_HEADER_LEN + payload.len());
    frame.push(0);
    let len = u32::try_from(payload.len()).expect("encoded response fits 32-bit gRPC length");
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    Bytes::from(frame)
}

/// Validates that `headers` contains exactly one `Content-Type` header equal
/// to `application/grpc` or `application/grpc+proto`.
pub(super) fn validate_content_type(headers: &HeaderMap) -> Result<(), RpcError> {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(first) = values.next() else {
        return Err(RpcError::status(
            GrpcCode::InvalidArgument,
            "missing_content_type",
        ));
    };
    if values.next().is_some() {
        return Err(RpcError::status(
            GrpcCode::InvalidArgument,
            "duplicate_content_type",
        ));
    }
    let Ok(raw) = first.to_str() else {
        return Err(RpcError::status(
            GrpcCode::InvalidArgument,
            "invalid_content_type",
        ));
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    if media_type.eq_ignore_ascii_case("application/grpc")
        || media_type.eq_ignore_ascii_case(GRPC_CONTENT_TYPE_PROTO)
    {
        Ok(())
    } else {
        Err(RpcError::status(
            GrpcCode::Unimplemented,
            "unsupported_content_type",
        ))
    }
}

/// Validates that any supplied `TE` header carries exactly `"trailers"`.
pub(super) fn validate_te_header(headers: &HeaderMap) -> Result<(), RpcError> {
    let mut values = headers.get_all(TE).iter();
    let Some(first) = values.next() else {
        return Ok(());
    };
    if values.next().is_some() {
        return Err(RpcError::status(GrpcCode::InvalidArgument, "invalid_te"));
    }
    let Ok(raw) = first.to_str() else {
        return Err(RpcError::status(GrpcCode::InvalidArgument, "invalid_te"));
    };
    if raw.trim().eq_ignore_ascii_case("trailers") {
        Ok(())
    } else {
        Err(RpcError::status(GrpcCode::InvalidArgument, "invalid_te"))
    }
}

/// Refuses any `grpc-encoding` header value other than `"identity"`.
pub(super) fn validate_grpc_encoding(headers: &HeaderMap) -> Result<(), RpcError> {
    let mut values = headers.get_all(&GRPC_ENCODING_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(());
    };
    if values.next().is_some() {
        return Err(RpcError::status(
            GrpcCode::Unimplemented,
            "unsupported_grpc_encoding",
        ));
    }
    let Ok(raw) = first.to_str() else {
        return Err(RpcError::status(
            GrpcCode::Unimplemented,
            "unsupported_grpc_encoding",
        ));
    };
    if raw.trim().eq_ignore_ascii_case("identity") {
        Ok(())
    } else {
        Err(RpcError::status(
            GrpcCode::Unimplemented,
            "unsupported_grpc_encoding",
        ))
    }
}

/// Resolved RPC timeout budget and whether a body read expiry represents a
/// server-enforced body timeout rather than a shorter client `grpc-timeout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TimeoutBudget {
    pub(super) effective: Duration,
    pub(super) close_on_body_timeout: bool,
}

/// Extracts and clamps the effective RPC deadline from `grpc-timeout` and
/// `body_read_timeout`.
pub(super) fn extract_timeout(
    headers: &HeaderMap,
    body_read_timeout: Duration,
) -> Result<TimeoutBudget, RpcError> {
    let cap = body_read_timeout.min(MAX_GRPC_TIMEOUT);
    let mut values = headers.get_all(&GRPC_TIMEOUT_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(TimeoutBudget {
            effective: cap,
            close_on_body_timeout: true,
        });
    };
    if values.next().is_some() {
        return Err(RpcError::status(
            GrpcCode::InvalidArgument,
            "invalid_grpc_timeout",
        ));
    }
    let Ok(raw) = first.to_str() else {
        return Err(RpcError::status(
            GrpcCode::InvalidArgument,
            "invalid_grpc_timeout",
        ));
    };
    let parsed = parse_grpc_timeout(raw).ok_or(RpcError::status(
        GrpcCode::InvalidArgument,
        "invalid_grpc_timeout",
    ))?;
    let effective = parsed.min(cap);
    Ok(TimeoutBudget {
        effective,
        close_on_body_timeout: effective >= cap,
    })
}

fn base_grpc_headers(headers: &mut HeaderMap) {
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(GRPC_CONTENT_TYPE_PROTO),
    );
    headers.insert(
        GRPC_ACCEPT_ENCODING_HEADER,
        HeaderValue::from_static("identity"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(http_util::NO_STORE));
    headers.insert(PRAGMA, HeaderValue::from_static(http_util::NO_CACHE));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static(NOSNIFF));
}

/// Builds an HTTP 200 gRPC success response with a length-prefixed payload and
/// trailing `grpc-status: 0`.
pub(super) fn ok_response(payload: &[u8]) -> Response<ResponseBody> {
    let frame = encode_unary_frame(payload);
    let mut trailers = HeaderMap::new();
    trailers.insert(
        GRPC_STATUS_HEADER,
        HeaderValue::from_static(GrpcCode::Ok.numeric_str()),
    );
    let mut response = Response::new(ResponseBody::grpc_message(frame, trailers));
    *response.status_mut() = StatusCode::OK;
    base_grpc_headers(response.headers_mut());
    response
}

/// Builds a `Trailers-Only` gRPC error response carrying `grpc-status`,
/// percent-encoded `grpc-message`, and optional `retry-after`.
pub(super) fn error_reply(error: RpcError) -> (GrpcCode, Response<ResponseBody>) {
    let mut response = Response::new(ResponseBody::empty());
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    base_grpc_headers(headers);
    headers.insert(
        GRPC_STATUS_HEADER,
        HeaderValue::from_static(error.code.numeric_str()),
    );
    let encoded_message = percent_encode_grpc_message(error.message);
    if let Ok(value) = HeaderValue::from_str(&encoded_message) {
        headers.insert(GRPC_MESSAGE_HEADER, value);
    }
    if let Some(secs) = error.retry_after_secs
        && let Ok(value) = HeaderValue::from_str(&secs.max(1).to_string())
    {
        headers.insert(RETRY_AFTER, value);
    }
    (error.code, response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_timeout_parser_accepts_valid_units_clamps_and_rejects_malformed() {
        assert_eq!(parse_grpc_timeout("500n"), Some(Duration::from_nanos(500)));
        assert_eq!(parse_grpc_timeout("250u"), Some(Duration::from_micros(250)));
        assert_eq!(parse_grpc_timeout("150m"), Some(Duration::from_millis(150)));
        assert_eq!(parse_grpc_timeout("5S"), Some(Duration::from_secs(5)));
        assert_eq!(parse_grpc_timeout("1M"), Some(MAX_GRPC_TIMEOUT));
        assert_eq!(parse_grpc_timeout("99999999H"), Some(MAX_GRPC_TIMEOUT));
        assert_eq!(parse_grpc_timeout("0S"), Some(Duration::ZERO));

        for invalid in [
            "",
            "S",
            "10",
            "123456789S",
            "-5S",
            " 5S",
            "5S ",
            "5s",
            "5X",
            "1.5S",
        ] {
            assert_eq!(parse_grpc_timeout(invalid), None, "input: {invalid}");
        }
    }

    #[test]
    fn grpc_message_percent_encoder_escapes_percent_controls_and_non_ascii() {
        assert_eq!(
            percent_encode_grpc_message("invalid_request"),
            "invalid_request"
        );
        assert_eq!(percent_encode_grpc_message("100% ok"), "100%25 ok");
        assert_eq!(
            percent_encode_grpc_message("line\r\nbreak"),
            "line%0D%0Abreak"
        );
        assert_eq!(percent_encode_grpc_message("café"), "caf%C3%A9");
    }

    #[test]
    fn unary_frame_codec_enforces_exact_length_and_compression_flags() {
        let frame = encode_unary_frame(b"hello");
        assert_eq!(
            frame.as_ref(),
            &[0, 0, 0, 0, 5, b'h', b'e', b'l', b'l', b'o']
        );
        assert_eq!(decode_unary_frame(&frame), Ok(b"hello".as_slice()));

        // Empty message frame.
        let empty = encode_unary_frame(&[]);
        assert_eq!(empty.as_ref(), &[0, 0, 0, 0, 0]);
        assert_eq!(decode_unary_frame(&empty), Ok([].as_slice()));

        // Truncated header.
        assert_eq!(
            decode_unary_frame(&[0, 0, 0, 0]),
            Err((GrpcCode::InvalidArgument, "truncated_grpc_frame"))
        );
        // Compressed flag 1 -> UNIMPLEMENTED.
        assert_eq!(
            decode_unary_frame(&[1, 0, 0, 0, 0]),
            Err((GrpcCode::Unimplemented, "compressed_frame_unsupported"))
        );
        // Invalid flag > 1 -> INVALID_ARGUMENT.
        assert_eq!(
            decode_unary_frame(&[2, 0, 0, 0, 0]),
            Err((GrpcCode::InvalidArgument, "invalid_grpc_frame_flag"))
        );
        // Truncated payload.
        assert_eq!(
            decode_unary_frame(&[0, 0, 0, 0, 5, 1, 2]),
            Err((GrpcCode::InvalidArgument, "invalid_grpc_frame_length"))
        );
        // Trailing bytes (second frame).
        assert_eq!(
            decode_unary_frame(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err((GrpcCode::InvalidArgument, "invalid_grpc_frame_length"))
        );
        // Oversized declared length.
        let huge = ((MAX_PROTO_BYTES as u32) + 1).to_be_bytes();
        assert_eq!(
            decode_unary_frame(&[0, huge[0], huge[1], huge[2], huge[3]]),
            Err((GrpcCode::ResourceExhausted, "payload_too_large"))
        );
    }

    #[test]
    fn te_header_validation_accepts_absent_or_trailers_and_rejects_other_values() {
        let empty = HeaderMap::new();
        assert_eq!(validate_te_header(&empty), Ok(()));

        let mut trailers = HeaderMap::new();
        trailers.insert(TE, HeaderValue::from_static("trailers"));
        assert_eq!(validate_te_header(&trailers), Ok(()));

        let mut gzip = HeaderMap::new();
        gzip.insert(TE, HeaderValue::from_static("gzip"));
        assert_eq!(
            validate_te_header(&gzip),
            Err(RpcError::status(GrpcCode::InvalidArgument, "invalid_te"))
        );

        let mut dup = HeaderMap::new();
        dup.append(TE, HeaderValue::from_static("trailers"));
        dup.append(TE, HeaderValue::from_static("trailers"));
        assert_eq!(
            validate_te_header(&dup),
            Err(RpcError::status(GrpcCode::InvalidArgument, "invalid_te"))
        );
    }

    #[test]
    fn extract_timeout_distinguishes_client_budget_from_server_body_ceiling() {
        let server_timeout = Duration::from_secs(15);

        let absent = HeaderMap::new();
        assert_eq!(
            extract_timeout(&absent, server_timeout),
            Ok(TimeoutBudget {
                effective: server_timeout,
                close_on_body_timeout: true,
            })
        );

        let mut shorter = HeaderMap::new();
        shorter.insert(GRPC_TIMEOUT_HEADER, HeaderValue::from_static("150m"));
        assert_eq!(
            extract_timeout(&shorter, server_timeout),
            Ok(TimeoutBudget {
                effective: Duration::from_millis(150),
                close_on_body_timeout: false,
            })
        );

        let mut equal = HeaderMap::new();
        equal.insert(GRPC_TIMEOUT_HEADER, HeaderValue::from_static("15S"));
        assert_eq!(
            extract_timeout(&equal, server_timeout),
            Ok(TimeoutBudget {
                effective: server_timeout,
                close_on_body_timeout: true,
            })
        );

        let mut longer = HeaderMap::new();
        longer.insert(GRPC_TIMEOUT_HEADER, HeaderValue::from_static("1M"));
        assert_eq!(
            extract_timeout(&longer, server_timeout),
            Ok(TimeoutBudget {
                effective: server_timeout,
                close_on_body_timeout: true,
            })
        );
    }
}
