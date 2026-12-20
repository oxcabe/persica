//! The cross-origin answer for the routes that a browser reads directly.
//!
//! RFC 9700 section 2.6 permits a browser-based client to read the token
//! endpoint, the metadata endpoint, and the key set endpoint, and it forbids a
//! cross-origin read at the authorization endpoint. This module holds the
//! registered origin set and the two headers that an answer on those three
//! routes carries.
//!
//! # Security invariant
//!
//! An origin is parsed into one canonical serialization of a scheme, a host,
//! and an optional port, and two origins match when the two serializations are
//! equal byte for byte. The set is a closed list that the operator writes, so
//! no answer carries a wildcard and no answer carries a credential. A request
//! origin that the set does not hold produces an answer with no
//! [`ACCESS_CONTROL_ALLOW_ORIGIN`] header, so a page on that origin cannot read
//! the body, and every answer on those routes carries [`VARY`], so a shared
//! cache cannot serve one origin's answer to another origin.
//!
//! The parser is a linear byte scan with no backtracking, no pattern, and a
//! fixed upper bound on the input length, so a hostile header cannot make the
//! parse loop.

pub use carozo::{MAX_ORIGIN_BYTES, OriginError};
use http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, HeaderValue, ORIGIN, VARY,
};
use http::{HeaderMap, Response};
use http_body_util::Full;

/// The header value that tells a cache that the answer depends on the origin.
pub const VARY_VALUE: &str = "Origin";

/// The `Access-Control-Expose-Headers` value emitted on CORS-matched
/// `/oauth2/token` and `/oauth2/userinfo` responses so browser clients can
/// read `DPoP-Nonce` and `WWW-Authenticate` challenges (RFC 9449 section 8).
pub const EXPOSE_DPOP_HEADERS: &str = "DPoP-Nonce, WWW-Authenticate";

/// One origin that a browser page can carry.
///
/// # Security invariant
///
/// The value is the canonical serialization that [`Origin::parse`] produced, so
/// two origins that name the same page compare equal and two origins that name
/// different pages never do. The scheme is lower case, the host is lower case,
/// and the port is omitted when it is the default port of the scheme, so the
/// value has one spelling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin(String);

impl Origin {
    /// Parses one origin into its canonical serialization.
    ///
    /// Delegates syntax validation and canonicalization to
    /// [`carozo::parse_canonical_origin`]. The accepted shape is
    /// `scheme://host` or `scheme://host:port`, where the scheme is `http` or
    /// `https`, the host is a domain name, an IPv4 literal, or a bracketed IPv6
    /// literal, and the port is a decimal count from 1 to 65535. A path, a
    /// query, a fragment, and a userinfo component are refused, because a
    /// browser never sends one in an `Origin` header.
    ///
    /// # Security invariant
    ///
    /// The parse refuses every byte that the serialization does not admit, so
    /// the returned value cannot carry a delimiter that a comparison would
    /// misread. The scan touches each byte once, so the cost is linear in the
    /// bounded input.
    ///
    /// # Error Conditions
    ///
    /// Returns [`OriginError`] when the value is longer than
    /// [`MAX_ORIGIN_BYTES`], when the scheme is not `http` or `https`, when the
    /// host is absent or malformed, when the port is absent from a written
    /// colon or outside the accepted range, or when a forbidden component
    /// appears.
    pub fn parse(value: &str) -> Result<Origin, OriginError> {
        carozo::parse_canonical_origin(value).map(Origin)
    }

    /// Returns the canonical serialization.
    ///
    /// # Security invariant
    ///
    /// The text is the value that [`Origin::parse`] accepted, so a comparison
    /// against a request origin compares canonical forms.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The origins that this deployment admits.
///
/// # Security invariant
///
/// The set is the value that the configuration parsed, so a request can read it
/// and cannot widen it. An empty set admits no origin, so a deployment that
/// writes no `[cors]` table answers every cross-origin read with no
/// [`ACCESS_CONTROL_ALLOW_ORIGIN`] header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CorsConfig {
    /// The registered origins, in the order that the operator wrote them.
    origins: Vec<Origin>,
}

impl CorsConfig {
    /// Builds the set from the origins that the configuration parsed.
    ///
    /// # Security invariant
    ///
    /// The set holds the values unchanged, and the configuration refuses a
    /// duplicate, so one origin appears at most once.
    #[must_use]
    pub fn new(origins: Vec<Origin>) -> CorsConfig {
        CorsConfig { origins }
    }

    /// Returns the set with no origin.
    ///
    /// # Security invariant
    ///
    /// The empty set admits no origin, which is the answer for a document that
    /// writes no `[cors]` table.
    #[must_use]
    pub fn empty() -> CorsConfig {
        CorsConfig {
            origins: Vec::new(),
        }
    }

    /// Returns the registered origins.
    ///
    /// # Security invariant
    ///
    /// The slice is the set that the configuration accepted, so a reader sees
    /// the origins that the operator wrote and no other one.
    #[must_use]
    pub fn origins(&self) -> &[Origin] {
        &self.origins
    }

    /// Returns the registered origin that equals the request origin.
    ///
    /// # Security invariant
    ///
    /// The comparison is a byte comparison of two canonical serializations, so
    /// a lookalike origin, a different port, a different scheme, and a
    /// superdomain all differ. A request origin that does not parse matches
    /// nothing.
    #[must_use]
    pub fn matching(&self, request: Option<&str>) -> Option<&Origin> {
        let request = request?;
        let request = Origin::parse(request).ok()?;
        self.origins.iter().find(|origin| **origin == request)
    }
}

/// Adds the cross-origin headers to an answer on a route that a page reads.
///
/// # Security invariant
///
/// Every answer carries [`VARY`], whether the origin matched or not, so a cache
/// keyed on the request keeps one origin's answer away from another origin. The
/// answer carries [`ACCESS_CONTROL_ALLOW_ORIGIN`] only when the request origin
/// is a registered one, and it echoes that registered value rather than the
/// received text, so the header cannot carry an origin that the operator did not
/// write. No answer carries a wildcard and no answer carries
/// `Access-Control-Allow-Credentials`, so a cross-origin reader receives the
/// body and no browser credential.
#[must_use]
pub fn answer(
    cors: &CorsConfig,
    headers: &HeaderMap,
    response: Response<Full<bytes::Bytes>>,
) -> Response<Full<bytes::Bytes>> {
    let allowed = cors.matching(request_origin(headers));
    let mut response = vary(response);
    if let Some(allowed) = allowed
        && let Ok(value) = HeaderValue::from_str(allowed.as_str())
    {
        response
            .headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    response
}

/// Adds cross-origin headers plus `Access-Control-Expose-Headers: DPoP-Nonce,
/// WWW-Authenticate` when the request origin matches the registered allowlist.
///
/// # Security invariant
///
/// Emits `Access-Control-Expose-Headers` only alongside an allowlisted
/// `Access-Control-Allow-Origin` match and never widens `OPTIONS` handling
/// (which continues to return `405 Method Not Allowed`).
#[must_use]
pub fn answer_with_dpop_headers(
    cors: &CorsConfig,
    headers: &HeaderMap,
    response: Response<Full<bytes::Bytes>>,
) -> Response<Full<bytes::Bytes>> {
    let allowed = cors.matching(request_origin(headers));
    let mut response = vary(response);
    if let Some(allowed) = allowed
        && let Ok(value) = HeaderValue::from_str(allowed.as_str())
    {
        let response_headers = response.headers_mut();
        response_headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, value);
        response_headers.insert(
            ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(EXPOSE_DPOP_HEADERS),
        );
    }
    response
}

/// States the origin variation on an answer to a readable route.
///
/// This function decorates an answer that the route gives without a cross-origin
/// grant, such as the `405` answer to a method that it does not accept, so every
/// answer on a readable route carries [`VARY`] and a cache never pairs a stored
/// answer with a request from another origin.
///
/// # Security invariant
///
/// The value is the constant [`VARY_VALUE`], so the header states one dependency
/// and carries nothing that a request supplied.
#[must_use]
pub fn vary(mut response: Response<Full<bytes::Bytes>>) -> Response<Full<bytes::Bytes>> {
    response
        .headers_mut()
        .insert(VARY, HeaderValue::from_static(VARY_VALUE));
    response
}

/// Returns the origin that the request states, or `None` when it states none.
///
/// # Security invariant
///
/// A header that appears twice, a header that is not visible ASCII, and a value
/// above [`MAX_ORIGIN_BYTES`] all report `None`, so an ambiguous request reads
/// no origin rather than one of two.
fn request_origin(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(ORIGIN).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let value = value.to_str().ok()?;
    if value.len() > MAX_ORIGIN_BYTES {
        return None;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_default_port_and_a_written_default_port_are_one_origin() {
        let written = Origin::parse("https://Client.Example:443").expect("an origin");
        let omitted = Origin::parse("https://client.example").expect("an origin");
        assert_eq!(written, omitted);
        assert_eq!(written.as_str(), "https://client.example");
    }

    #[test]
    fn a_non_default_port_survives_the_canonical_serialization() {
        let origin = Origin::parse("HTTP://127.0.0.1:5173").expect("an origin");
        assert_eq!(origin.as_str(), "http://127.0.0.1:5173");
    }

    #[test]
    fn an_ipv6_literal_is_accepted_and_canonicalized() {
        let origin = Origin::parse("http://[::1]:5173").expect("an origin");
        assert_eq!(origin.as_str(), "http://[::1]:5173");

        let expanded = Origin::parse("http://[::01]:5173").expect("a valid IPv6 literal");
        assert_eq!(expanded.as_str(), "http://[::1]:5173");
        assert_eq!(expanded, origin);

        let full = Origin::parse("https://[2001:0DB8::0001]").expect("a valid IPv6 literal");
        assert_eq!(full.as_str(), "https://[2001:db8::1]");
    }

    #[test]
    fn a_path_a_query_a_fragment_and_a_userinfo_component_are_refused() {
        for value in [
            "https://client.example/",
            "https://client.example/callback",
            "https://client.example?next=1",
            "https://client.example#top",
            "https://person@client.example",
        ] {
            assert_eq!(Origin::parse(value), Err(OriginError::Component), "{value}");
        }
    }

    #[test]
    fn a_scheme_other_than_http_or_https_is_refused() {
        for value in [
            "ftp://client.example",
            "client.example",
            "//client.example",
            "",
        ] {
            assert!(Origin::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn a_malformed_host_or_port_is_refused() {
        for value in [
            "https://",
            "https://-client.example",
            "https://client..example",
            "https://client.example:",
            "https://client.example:0",
            "https://client.example:08443",
            "https://client.example:65536",
            "https://client.example:8o",
            "https://[::1",
            "https://[]",
            "https://[::::]",
        ] {
            assert!(Origin::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn only_a_registered_origin_matches() {
        let set = CorsConfig::new(vec![
            Origin::parse("http://127.0.0.1:5173").expect("an origin"),
        ]);
        assert!(set.matching(Some("http://127.0.0.1:5173")).is_some());
        for value in [
            "http://127.0.0.1:5174",
            "https://127.0.0.1:5173",
            "http://127.0.0.1",
            "http://evil.example",
            "null",
            "",
        ] {
            assert!(set.matching(Some(value)).is_none(), "{value}");
        }
        assert!(set.matching(None).is_none());
    }
}
