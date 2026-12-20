//! Shared HTTP response builders, media-type checks, redirect parameter
//! encoding, and double-submit CSRF validation helpers for `persica-server`.
//!
//! Centralizing these HTTP adapter helpers keeps RFC 6749 section 5.1 cache
//! directives, RFC 6749 section 5.2 OAuth error challenges, `nosniff` headers,
//! RFC 3986 percent-encoding, and constant-time double-submit cookie checks
//! consistent across every public and administrative endpoint.
//!
//! # Security invariant
//!
//! Every JSON response built here carries `Content-Type: application/json` and
//! `X-Content-Type-Options: nosniff`. Every OAuth error denial carries a closed
//! error code with no `error_description`, emits `401 Unauthorized` with
//! `WWW-Authenticate: Basic realm="persica"` only for `invalid_client` when an HTTP
//! `Authorization` header was supplied, and attaches cache-prevention headers.
//! Double-submit CSRF and correlator cookie comparisons run in constant time.

use core::net::{IpAddr, Ipv4Addr};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use bytes::Bytes;
use carozo::{DpopNonce, ErrorCode, Fault, ProtocolError, SessionHash, Timestamp};
use http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue, PRAGMA,
    SET_COOKIE, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, Response, StatusCode};
use http_body_util::Full;
use serde::Serialize;

use crate::cookie::{self, CSRF_COOKIE, SESSION_COOKIE};
use crate::dpop;
use crate::pages::NOSNIFF;
use crate::totp::CSRF_HEADER;

/// Media type for JSON HTTP requests and responses.
pub(crate) const JSON_MEDIA_TYPE: &str = "application/json";

/// Media type for OAuth `application/x-www-form-urlencoded` form requests.
pub(crate) const FORM_URLENCODED_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";

/// RFC 6749 section 5.1 `Cache-Control` directive forbidding credential caching.
pub(crate) const NO_STORE: &str = "no-store";

/// RFC 6749 section 5.1 HTTP/1.0 `Pragma` directive forbidding credential caching.
pub(crate) const NO_CACHE: &str = "no-cache";

/// RFC 6749 section 5.2 `WWW-Authenticate` challenge for `401 invalid_client`.
pub(crate) const WWW_AUTHENTICATE_BASIC: &str = "Basic realm=\"persica\"";

/// Smallest `Retry-After` delay advertised on lockout or rate-limit answers, in seconds.
pub(crate) const MINIMUM_RETRY_SECONDS: u64 = 1;

/// Closed JSON error body carrying one static error code and no description.
#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

/// Builds a JSON response with `Content-Type: application/json` and
/// `X-Content-Type-Options: nosniff`.
pub(crate) fn json_bytes(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::from(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(JSON_MEDIA_TYPE));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static(NOSNIFF));
    response
}

/// Serializes `payload` with `serde_json` and returns a `nosniff` JSON response.
pub(crate) fn json_value<T: Serialize>(status: StatusCode, payload: &T) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(payload).expect("static response schema serializes");
    json_bytes(status, Bytes::from(bytes))
}

/// Attaches `Cache-Control: <cache_control>` and `Pragma: no-cache` headers to
/// `response`.
pub(crate) fn with_cache_directives(
    mut response: Response<Full<Bytes>>,
    cache_control: &'static str,
) -> Response<Full<Bytes>> {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(cache_control));
    headers.insert(PRAGMA, HeaderValue::from_static(NO_CACHE));
    response
}

/// Attaches RFC 6749 section 5.1 cache-prevention headers (`Cache-Control:
/// no-store` and `Pragma: no-cache`) to `response`.
pub(crate) fn with_no_store(response: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    with_cache_directives(response, NO_STORE)
}

/// Serializes `payload` as JSON with `nosniff` and RFC 6749 section 5.1
/// cache-prevention headers.
pub(crate) fn json_no_store<T: Serialize>(
    status: StatusCode,
    payload: &T,
) -> Response<Full<Bytes>> {
    with_no_store(json_value(status, payload))
}

/// Builds a JSON error response carrying `{"error":"<code>"}` with `nosniff`
/// and RFC 6749 section 5.1 cache-prevention headers.
pub(crate) fn error_json(status: StatusCode, code: &str) -> Response<Full<Bytes>> {
    json_no_store(status, &ErrorBody { error: code })
}

/// Builds an empty response carrying `Cache-Control: no-store`, `Pragma:
/// no-cache`, and `X-Content-Type-Options: nosniff`.
pub(crate) fn empty_no_store(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static(NOSNIFF));
    with_no_store(response)
}

/// Builds an empty `503 Service Unavailable` response with `Cache-Control:
/// no-store`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`.
pub(crate) fn unavailable() -> Response<Full<Bytes>> {
    empty_no_store(StatusCode::SERVICE_UNAVAILABLE)
}

/// Logs `fault` using only closed static diagnostic fields and builds a
/// cache-prevented empty `503` or `500` HTTP response.
///
/// # Security invariant
///
/// Emits only static fault kind and capability identifiers to operator logs,
/// never secrets or attacker-supplied bytes, and never converts a core
/// [`Fault`] into a `200` or `400` response.
pub(crate) fn fault_response(fault: Fault) -> Response<Full<Bytes>> {
    fault_response_with_cache_control(fault, NO_STORE)
}

/// Logs `fault` using only closed static diagnostic fields and builds an empty
/// `503` or `500` HTTP response with an explicit `Cache-Control` directive.
pub(crate) fn fault_response_with_cache_control(
    fault: Fault,
    cache_control: &'static str,
) -> Response<Full<Bytes>> {
    let status = match fault {
        Fault::Unavailable(unavailable) => {
            tracing::error!(
                fault_kind = "unavailable",
                capability = unavailable.capability,
                "protocol handler failed because a capability is unavailable"
            );
            StatusCode::SERVICE_UNAVAILABLE
        }
        Fault::Invariant(detail) => {
            tracing::error!(
                fault_kind = "invariant",
                detail,
                "protocol handler encountered an internal invariant fault"
            );
            StatusCode::INTERNAL_SERVER_ERROR
        }
        _ => {
            tracing::error!(
                fault_kind = "unknown",
                "protocol handler encountered an unrecognized internal fault"
            );
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static(NOSNIFF));
    with_cache_directives(response, cache_control)
}

/// Builds an RFC 6749 section 5.2 OAuth JSON error denial with `Cache-Control:
/// no-store`, `Pragma: no-cache`, optional `WWW-Authenticate: Basic realm="persica"`,
/// and optional `DPoP-Nonce`.
pub(crate) fn oauth_denial(
    denial: ProtocolError,
    basic_challenge: bool,
    dpop_nonce: Option<&DpopNonce>,
) -> Response<Full<Bytes>> {
    oauth_denial_with_cache_control(denial, basic_challenge, dpop_nonce, NO_STORE)
}

/// Builds an RFC 6749 section 5.2 OAuth JSON error denial using an explicit
/// `Cache-Control` value (such as RFC 9126 `no-cache, no-store` on PAR).
///
/// # Security invariant
///
/// Emits `401 Unauthorized` with `WWW-Authenticate: Basic realm="persica"` only
/// when `denial.code()` is [`ErrorCode::InvalidClient`] and `basic_challenge`
/// is true (an HTTP `Authorization` header was supplied). Every other denial
/// emits `400 Bad Request` with no `WWW-Authenticate` header and no
/// `error_description`.
pub(crate) fn oauth_denial_with_cache_control(
    denial: ProtocolError,
    basic_challenge: bool,
    dpop_nonce: Option<&DpopNonce>,
    cache_control: &'static str,
) -> Response<Full<Bytes>> {
    let is_unauthorized = denial.code() == ErrorCode::InvalidClient && basic_challenge;
    let status = if is_unauthorized {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::BAD_REQUEST
    };
    let mut response = with_cache_directives(
        json_value(
            status,
            &ErrorBody {
                error: denial.code().as_str(),
            },
        ),
        cache_control,
    );
    if is_unauthorized {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(WWW_AUTHENTICATE_BASIC),
        );
    }
    if let Some(nonce) = dpop_nonce {
        dpop::insert_dpop_nonce_header(&mut response, nonce);
    }
    response
}

/// Extracts at most one ASCII `Authorization` header value from `headers`.
///
/// # Security invariant
///
/// Multiple `Authorization` headers or non-ASCII bytes return `Err(())` so
/// callers fail closed with `401 invalid_client` rather than trusting an
/// ambiguous header list.
pub(crate) fn extract_authorization(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    first.to_str().map(Some).map_err(|_| ())
}

/// Reports whether `headers` carries exactly one `Content-Type` header whose
/// media type matches `expected` (case-insensitive, ignoring parameters).
pub(crate) fn has_media_type(headers: &HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(header) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(raw) = header.to_str() else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case(expected)
}

/// Reports whether `headers` carries exactly one
/// `Content-Type: application/x-www-form-urlencoded` header.
pub(crate) fn is_form_urlencoded(headers: &HeaderMap) -> bool {
    has_media_type(headers, FORM_URLENCODED_MEDIA_TYPE)
}

/// Reports whether `headers` carries exactly one `Content-Type: application/json`
/// header.
pub(crate) fn is_json(headers: &HeaderMap) -> bool {
    has_media_type(headers, JSON_MEDIA_TYPE)
}

/// Reports whether the request declares a JSON content type or lists
/// `application/json` in an `Accept` header.
pub(crate) fn prefers_json(headers: &HeaderMap) -> bool {
    if is_json(headers) {
        return true;
    }
    headers
        .get_all(ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|raw| {
            raw.split(',')
                .map(|part| part.split(';').next().unwrap_or("").trim())
                .any(|media| media.eq_ignore_ascii_case(JSON_MEDIA_TYPE))
        })
}

/// Appends `value` to `target`, percent-encoding every byte outside the RFC
/// 3986 section 2.3 unreserved set (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
pub(crate) fn encode_unreserved(value: &str, target: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            target.push(char::from(byte));
        } else {
            target.push('%');
            target.push(char::from(HEX[usize::from(byte >> 4)]));
            target.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
}

/// Appends one percent-encoded query parameter `name=value` to `target`,
/// choosing `?` or `&` without disturbing existing query parameters.
pub(crate) fn append_query_parameter(target: &mut String, name: &str, value: &str) {
    match target.as_bytes().last() {
        Some(b'?') | Some(b'&') => {}
        _ if target.contains('?') => target.push('&'),
        _ => target.push('?'),
    }
    target.push_str(name);
    target.push('=');
    encode_unreserved(value, target);
}

/// Extracts a parsed [`SessionHash`] from the `__Host-persica-session` cookie.
pub(crate) fn session_hash_from(headers: &HeaderMap) -> Option<SessionHash> {
    cookie::value(headers, SESSION_COOKIE).and_then(SessionHash::from_encoded_id)
}

/// Validates a double-submit cookie named `cookie_name` against `submitted` in
/// constant time.
pub(crate) fn validate_double_submit_cookie(
    headers: &HeaderMap,
    cookie_name: &str,
    submitted: &str,
) -> bool {
    cookie::value(headers, cookie_name).is_some_and(|expected| cookie::same(submitted, expected))
}

/// Extracts at most one ASCII `X-CSRF-Token` header value from `headers`.
///
/// # Security invariant
///
/// Iterates every `X-CSRF-Token` header value and returns `None` when more than
/// one header is present or when any value is non-ASCII, failing closed against
/// duplicate-header ambiguity.
pub(crate) fn extract_csrf_header(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(CSRF_HEADER).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok().map(str::trim)
}

/// Validates double-submit CSRF protection by comparing `__Host-persica-csrf` in
/// constant time against `form_token` or a single `X-CSRF-Token` request
/// header.
pub(crate) fn validate_csrf(headers: &HeaderMap, form_token: Option<&str>) -> Option<String> {
    let cookie_token = cookie::value(headers, CSRF_COOKIE)?;
    let submitted = match form_token {
        Some(token) => token,
        None => extract_csrf_header(headers)?,
    };
    if cookie::same(cookie_token, submitted) {
        Some(cookie_token.to_owned())
    } else {
        None
    }
}

/// Appends the `__Host-persica-csrf` cookie and `X-CSRF-Token` response header to
/// `response`.
pub(crate) fn attach_csrf(response: &mut Response<Full<Bytes>>, token: &str) {
    let headers = response.headers_mut();
    headers.append(
        SET_COOKIE,
        HeaderValue::from_str(&cookie::csrf_cookie(token))
            .expect("minted CSRF cookie is visible ASCII"),
    );
    headers.insert(
        HeaderName::from_static(CSRF_HEADER),
        HeaderValue::from_str(token).expect("minted CSRF token is visible ASCII"),
    );
}

/// Computes a positive `Retry-After` delay in whole seconds (rounded up, floor
/// [`MINIMUM_RETRY_SECONDS`]) between `now` and `until`.
pub(crate) fn retry_after_seconds(until: Timestamp, now: Timestamp) -> u64 {
    let wait_ms = until.as_millis().saturating_sub(now.as_millis()).max(0);
    u64::try_from(wait_ms)
        .unwrap_or(0)
        .div_ceil(1_000)
        .max(MINIMUM_RETRY_SECONDS)
}

/// Mask retaining the `/64` network prefix of an IPv6 address, matching
/// [`crate::rate_limit::RateLimiter`].
const IPV6_PREFIX_64_MASK: u128 = 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000;

/// Maximum number of active peer suppression entries held by
/// [`RateLimitAuditCoalescer`].
const MAX_COALESCED_AUDIT_PEERS: usize = 16_384;

/// Calls between periodic sweeps of expired rate-limit audit suppression
/// entries.
const AUDIT_COALESCE_SWEEP_INTERVAL: u64 = 256;

/// Normalized peer bucket key matching [`crate::rate_limit::RateLimiter`].
#[derive(Clone, Copy, Hash, PartialEq, Eq)]
enum CoalescePeerKey {
    V4(Ipv4Addr),
    V6Prefix64(u128),
}

impl CoalescePeerKey {
    fn from_ip(peer: IpAddr) -> CoalescePeerKey {
        match peer {
            IpAddr::V4(v4) => CoalescePeerKey::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => CoalescePeerKey::V4(v4),
                None => CoalescePeerKey::V6Prefix64(u128::from(v6) & IPV6_PREFIX_64_MASK),
            },
        }
    }
}

/// Synchronized state inside [`RateLimitAuditCoalescer`].
struct CoalesceState {
    /// Earliest instant (`ms`) at which a new `rate_limited` audit record can
    /// be emitted for each normalized peer bucket.
    suppressed_until: HashMap<CoalescePeerKey, i64>,
    calls: u64,
}

/// Bounded per-peer coalescer that limits `AuditEvent::rate_limited`
/// persistence to at most once per rate-limit window per peer.
///
/// # Security invariant
///
/// Prevents unauthenticated `429` floods from saturating durable audit storage
/// or evicting unrelated security records from the in-memory audit ring while
/// allowing lock-free Prometheus counters to record every rejected request.
pub(crate) struct RateLimitAuditCoalescer {
    state: Mutex<CoalesceState>,
}

impl RateLimitAuditCoalescer {
    /// Creates an empty audit coalescer.
    #[must_use]
    pub(crate) fn new() -> RateLimitAuditCoalescer {
        RateLimitAuditCoalescer {
            state: Mutex::new(CoalesceState {
                suppressed_until: HashMap::new(),
                calls: 0,
            }),
        }
    }

    /// Returns `true` when `AuditEvent::rate_limited` must be persisted for
    /// `peer` in the current rate-limit window ending in `retry_after_secs`,
    /// and `false` when an event was already persisted for this peer window or
    /// the bounded suppression table is full of active abusers.
    pub(crate) fn should_emit(&self, peer: IpAddr, now: Timestamp, retry_after_secs: u64) -> bool {
        let now_ms = now.as_millis();
        let key = CoalescePeerKey::from_ip(peer);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.calls = state.calls.wrapping_add(1);

        if let Some(&until_ms) = state.suppressed_until.get(&key)
            && now_ms < until_ms
        {
            return false;
        }

        let periodic = state.calls.is_multiple_of(AUDIT_COALESCE_SWEEP_INTERVAL);
        let at_cap = state.suppressed_until.len() >= MAX_COALESCED_AUDIT_PEERS;
        if periodic || at_cap {
            state
                .suppressed_until
                .retain(|_, until_ms| now_ms < *until_ms);
        }
        if !state.suppressed_until.contains_key(&key)
            && state.suppressed_until.len() >= MAX_COALESCED_AUDIT_PEERS
        {
            return false;
        }

        let window_ms =
            i64::try_from(retry_after_secs.max(1).saturating_mul(1_000)).unwrap_or(i64::MAX);
        let until_ms = now_ms.saturating_add(window_ms);
        state.suppressed_until.insert(key, until_ms);
        true
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use carozo::{Fault, Timestamp};
    use http::header::{COOKIE, HeaderName, HeaderValue};
    use http::{HeaderMap, StatusCode};

    use super::*;

    #[test]
    fn extract_csrf_header_rejects_duplicate_headers_and_accepts_single_value() {
        let mut single = HeaderMap::new();
        single.insert(
            HeaderName::from_static(CSRF_HEADER),
            HeaderValue::from_static("token-abc"),
        );
        assert_eq!(extract_csrf_header(&single), Some("token-abc"));

        let mut duplicate = HeaderMap::new();
        duplicate.append(
            HeaderName::from_static(CSRF_HEADER),
            HeaderValue::from_static("token-abc"),
        );
        duplicate.append(
            HeaderName::from_static(CSRF_HEADER),
            HeaderValue::from_static("token-abc"),
        );
        assert_eq!(extract_csrf_header(&duplicate), None);

        duplicate.insert(
            COOKIE,
            HeaderValue::from_static("__Host-persica-csrf=token-abc"),
        );
        assert_eq!(validate_csrf(&duplicate, None), None);
    }

    #[test]
    fn fault_response_maps_unavailable_to_503_and_invariant_to_500() {
        let unavailable = fault_response(Fault::unavailable("grants"));
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            unavailable
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some(NO_STORE)
        );

        let invariant = fault_response(Fault::invariant("broken invariant"));
        assert_eq!(invariant.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn rate_limit_audit_coalescer_emits_once_per_peer_window() {
        let coalescer = RateLimitAuditCoalescer::new();
        let peer_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let peer_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
        let v6_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 1, 0, 0, 0, 1));
        let v6_b = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 1, 0, 0, 0, 2));
        let t0 = Timestamp::from_millis(10_000);

        // First limited request emits; subsequent rejections in the same window coalesce.
        assert!(coalescer.should_emit(peer_a, t0, 60));
        for offset in 1..25 {
            assert!(!coalescer.should_emit(
                peer_a,
                Timestamp::from_millis(10_000 + offset * 1_000),
                60 - offset as u64,
            ));
        }

        // Distinct peers emit independently.
        assert!(coalescer.should_emit(peer_b, t0, 60));

        // IPv6 peers inside the same /64 prefix coalesce together.
        assert!(coalescer.should_emit(v6_a, t0, 60));
        assert!(!coalescer.should_emit(v6_b, Timestamp::from_millis(20_000), 50));

        // After the window expires, the peer emits again on the next limit event.
        let next_window = Timestamp::from_millis(70_000);
        assert!(coalescer.should_emit(peer_a, next_window, 60));
        assert!(!coalescer.should_emit(peer_a, Timestamp::from_millis(71_000), 59));
    }
}
