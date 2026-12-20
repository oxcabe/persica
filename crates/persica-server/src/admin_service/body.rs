//! HTTP response body and header helpers for the administrative listener.
//!
//! Provides the zero-`unsafe` trailer-capable [`ResponseBody`], Bearer token
//! extraction, and closed JSON and empty response constructors that enforce
//! `Cache-Control: no-store`, `Pragma: no-cache`, and
//! `X-Content-Type-Options: nosniff` on every administrative reply.
//!
//! # Security invariant
//!
//! [`ResponseBody`] holds only owned immutable [`Bytes`] and [`HeaderMap`]
//! values with zero `unsafe` code. Every response omits CORS headers and sets
//! cache-prevention and MIME-sniffing headers before leaving the server.

use core::convert::Infallible;
use core::pin::Pin;
use core::task::{Context, Poll};

use bytes::Bytes;
use carozo::Secret;
use http::header::{
    CACHE_CONTROL, CONTENT_TYPE, PRAGMA, RETRY_AFTER, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use hyper::body::{Frame, SizeHint};
use serde::Serialize;

use crate::admin_control::AdminError;
use crate::http_util;
use crate::pages::NOSNIFF;

/// `WWW-Authenticate` challenge returned when admin Bearer auth fails.
const WWW_AUTH_ADMIN: &str = "Bearer realm=\"persica-admin\"";

/// Closed JSON error payload carrying one static error code.
#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

/// Zero-`unsafe` HTTP response body supporting single-buffer payloads and
/// optional HTTP/2 trailer frames.
///
/// REST responses construct this type with [`ResponseBody::from_full`] or
/// [`ResponseBody::empty`] to emit an exact `Content-Length` hint matching
/// `Full<Bytes>`. gRPC responses construct this type with
/// [`ResponseBody::grpc_message`] to emit one length-prefixed data frame
/// followed by a trailing `HEADERS` frame carrying `grpc-status`, or with
/// [`ResponseBody::empty`] for `Trailers-Only` error responses that set
/// `END_STREAM` on the initial `HEADERS` frame.
///
/// # Security invariant
///
/// Contains only owned immutable [`Bytes`] and [`HeaderMap`] values with zero
/// `unsafe` code, zero interior mutability, and bounded in-memory length.
#[derive(Debug, Default)]
pub struct ResponseBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl ResponseBody {
    /// Builds a body carrying one complete data payload with no trailers.
    ///
    /// # Security invariant
    ///
    /// Reports an exact [`SizeHint`] and sets `is_end_stream()` to `true` when
    /// `bytes` is empty so empty responses omit needless empty data frames.
    #[must_use]
    pub fn from_full(bytes: Bytes) -> ResponseBody {
        ResponseBody {
            data: (!bytes.is_empty()).then_some(bytes),
            trailers: None,
        }
    }

    /// Builds a trailed response body carrying an optional length-prefixed
    /// gRPC message payload followed by an HTTP/2 trailers frame.
    ///
    /// # Security invariant
    ///
    /// Reports an unbounded [`SizeHint`] whenever trailers are present so
    /// `hyper` never emits a `Content-Length` header that would conflict with
    /// HTTP/2 trailer framing.
    #[must_use]
    pub fn grpc_message(bytes: Bytes, trailers: HeaderMap) -> ResponseBody {
        ResponseBody {
            data: (!bytes.is_empty()).then_some(bytes),
            trailers: (!trailers.is_empty()).then_some(trailers),
        }
    }

    /// Builds an empty response body with no data frames and no trailer frames.
    ///
    /// # Security invariant
    ///
    /// Reports `is_end_stream() == true` immediately so `hyper` sets
    /// `END_STREAM` on the initial `HEADERS` frame for `204 No Content` and
    /// gRPC `Trailers-Only` responses.
    #[must_use]
    pub const fn empty() -> ResponseBody {
        ResponseBody {
            data: None,
            trailers: None,
        }
    }
}

impl hyper::body::Body for ResponseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(data) = this.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if let Some(trailers) = this.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none() && self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        if self.trailers.is_some() {
            SizeHint::default()
        } else {
            let len = self.data.as_ref().map_or(0, Bytes::len);
            SizeHint::with_exact(u64::try_from(len).unwrap_or(u64::MAX))
        }
    }
}

/// Extracts an `Authorization: Bearer <token>` header value into a zeroizing
/// [`Secret`].
pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Option<Secret<String>> {
    let header = http_util::extract_authorization(headers).ok()??;
    let (scheme, token) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") || token.is_empty() || token.contains(' ') {
        return None;
    }
    Some(Secret::new(token.to_owned()))
}

/// Maps transport-neutral [`AdminError`] values to exact HTTP status codes,
/// security headers, and closed JSON error bodies.
pub(super) fn admin_error_response(error: AdminError) -> Response<ResponseBody> {
    match error {
        AdminError::RateLimited { retry_after_secs } => rate_limited(retry_after_secs),
        AdminError::Unauthorized => unauthorized(),
        AdminError::InvalidArgument(code) => error_json(StatusCode::BAD_REQUEST, code),
        AdminError::NotFound => error_json(StatusCode::NOT_FOUND, "not_found"),
        AdminError::AlreadyExists => error_json(StatusCode::CONFLICT, "already_exists"),
        AdminError::FailedPrecondition(code) => error_json(StatusCode::CONFLICT, code),
        AdminError::PayloadTooLarge => empty(StatusCode::PAYLOAD_TOO_LARGE),
        AdminError::Unavailable("tls_bootstrap_pending") => {
            error_json(StatusCode::SERVICE_UNAVAILABLE, "tls_bootstrap_pending")
        }
        AdminError::Unavailable(_) => empty(StatusCode::SERVICE_UNAVAILABLE),
    }
}

/// Adds `Cache-Control: no-store` and `Pragma: no-cache` headers to `response`.
pub(super) fn with_no_store(mut response: Response<ResponseBody>) -> Response<ResponseBody> {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(http_util::NO_STORE));
    headers.insert(PRAGMA, HeaderValue::from_static(http_util::NO_CACHE));
    response
}

fn rate_limited(retry_after_secs: u64) -> Response<ResponseBody> {
    let mut response = error_json(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
    if let Ok(value) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
        response.headers_mut().insert(RETRY_AFTER, value);
    }
    response
}

fn unauthorized() -> Response<ResponseBody> {
    let mut response = error_json(StatusCode::UNAUTHORIZED, "unauthorized");
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static(WWW_AUTH_ADMIN));
    response
}

/// Builds a closed JSON error response carrying a static `code`.
pub(super) fn error_json(status: StatusCode, code: &'static str) -> Response<ResponseBody> {
    json_body(status, &ErrorBody { error: code })
}

/// Serializes `payload` as an `application/json` response with security headers.
pub(super) fn json_body<T: Serialize>(status: StatusCode, payload: &T) -> Response<ResponseBody> {
    let bytes = serde_json::to_vec(payload).expect("static response schema serializes");
    let mut response = Response::new(ResponseBody::from_full(Bytes::from(bytes)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(http_util::JSON_MEDIA_TYPE),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static(NOSNIFF));
    with_no_store(response)
}

/// Builds an empty response carrying `status` and standard security headers.
pub(super) fn empty(status: StatusCode) -> Response<ResponseBody> {
    let mut response = Response::new(ResponseBody::empty());
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static(NOSNIFF));
    with_no_store(response)
}

#[cfg(test)]
mod tests {
    use http::header::HeaderName;
    use http_body_util::BodyExt as _;
    use hyper::body::Body as _;

    use super::*;

    #[tokio::test]
    async fn response_body_from_full_reports_exact_size_and_single_data_frame() {
        let body = ResponseBody::from_full(Bytes::from_static(b"{\"ok\":true}"));
        assert!(!body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(11));

        let collected = body.collect().await.expect("infallible body collects");
        assert!(collected.trailers().is_none());
        assert_eq!(collected.to_bytes(), Bytes::from_static(b"{\"ok\":true}"));
    }

    #[tokio::test]
    async fn response_body_empty_sets_end_stream_immediately() {
        let empty_body = ResponseBody::empty();
        assert!(empty_body.is_end_stream());
        assert_eq!(empty_body.size_hint().exact(), Some(0));
        let collected = empty_body
            .collect()
            .await
            .expect("infallible body collects");
        assert!(collected.trailers().is_none());
        assert!(collected.to_bytes().is_empty());

        let zero_full = ResponseBody::from_full(Bytes::new());
        assert!(zero_full.is_end_stream());
        assert_eq!(zero_full.size_hint().exact(), Some(0));
    }

    #[tokio::test]
    async fn response_body_grpc_message_emits_data_then_trailers_without_exact_size() {
        let mut trailers = HeaderMap::new();
        trailers.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("0"),
        );
        let payload = Bytes::from_static(&[0, 0, 0, 0, 0]);
        let body = ResponseBody::grpc_message(payload.clone(), trailers);
        assert!(!body.is_end_stream());
        assert_eq!(body.size_hint().exact(), None);
        assert_eq!(body.size_hint().lower(), 0);
        assert_eq!(body.size_hint().upper(), None);

        let collected = body.collect().await.expect("infallible body collects");
        assert_eq!(
            collected.trailers().and_then(|t| t.get("grpc-status")),
            Some(&HeaderValue::from_static("0"))
        );
        assert_eq!(collected.to_bytes(), payload);
    }

    #[tokio::test]
    async fn response_body_grpc_message_with_empty_data_emits_trailers_only_frame() {
        let mut trailers = HeaderMap::new();
        trailers.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("7"),
        );
        let body = ResponseBody::grpc_message(Bytes::new(), trailers);
        assert!(!body.is_end_stream());
        assert_eq!(body.size_hint().exact(), None);

        let collected = body.collect().await.expect("infallible body collects");
        assert_eq!(
            collected.trailers().and_then(|t| t.get("grpc-status")),
            Some(&HeaderValue::from_static("7"))
        );
        assert!(collected.to_bytes().is_empty());
    }
}
