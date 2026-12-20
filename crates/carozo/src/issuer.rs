//! The identifier of this deployment.
//!
//! The issuer identifier appears in every token and in every discovery
//! document, so the value is a byte string that the server compares exactly.
//! The type never normalizes it.

use core::fmt;
use core::str::FromStr;

use thiserror::Error;

use crate::uri::{self, UriError};

/// The identifier of this deployment, which appears in every token and every
/// discovery document.
///
/// The value is the exact string that the operator configured. Construction
/// accepts a uniform resource locator (URL) with the `https` scheme and no
/// other scheme, because the listener serves no cleartext transport and a
/// cleartext issuer would name a scheme that the process does not serve.
///
/// # Security invariant
///
/// The stored bytes are the accepted bytes. The type performs no trimming, no
/// case folding, no trailing-slash insertion, and no relative-reference
/// resolution, because redirect matching and mix-up defence compare the issuer
/// with an exact string comparison. Two deployments that differ by one byte
/// are two issuers, and a client that accepted either value must compare the
/// value it was given.
///
/// ```
/// # use carozo::Issuer;
/// let issuer: Issuer = "https://issuer.example".parse().expect("an https issuer");
/// assert_eq!(issuer.as_str(), "https://issuer.example");
/// assert_eq!(issuer.to_string(), "https://issuer.example");
/// assert!("http://127.0.0.1:8080".parse::<Issuer>().is_err());
/// ```
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct Issuer(String);

impl Issuer {
    /// Parses an issuer identifier, which must be an absolute URL with no
    /// userinfo part, no query, and no fragment.
    ///
    /// # Security invariant
    ///
    /// The accepted string is stored without modification, so a later
    /// comparison against a token claim or a discovery document compares the
    /// exact bytes that the operator configured. Every scheme other than
    /// `https` is refused, because the listener terminates transport security
    /// itself and a cleartext issuer would reach the authorization endpoint and
    /// the token endpoint through an attacker on the path.
    ///
    /// # Error Conditions
    ///
    /// Returns [`IssuerError`] when the value is empty, is a relative
    /// reference, uses a scheme other than `http` or `https`, carries userinfo,
    /// a query, or a fragment, carries no host, names a malformed host, carries
    /// a port that is not a number in the range 1 to 65535, or contains a byte
    /// outside the URL character set.
    pub fn parse(value: &str) -> Result<Issuer, IssuerError> {
        let parsed = uri::parse(value).map_err(|error| match error {
            UriError::Empty => IssuerError::Empty,
            UriError::ForbiddenByte => IssuerError::UnsupportedCharacter,
            UriError::NotAbsolute => IssuerError::NotAbsolute,
            UriError::UserInfo => IssuerError::UserInfo,
            UriError::EmptyHost => IssuerError::EmptyHost,
            UriError::MalformedHost => IssuerError::MalformedHost,
            UriError::InvalidPort => IssuerError::InvalidPort,
        })?;

        if !parsed.scheme.eq_ignore_ascii_case("https") {
            return Err(if parsed.scheme.eq_ignore_ascii_case("http") {
                IssuerError::InsecureScheme
            } else {
                IssuerError::UnsupportedScheme
            });
        }
        if parsed.fragment.is_some() {
            return Err(IssuerError::Fragment);
        }
        if parsed.query.is_some() {
            return Err(IssuerError::Query);
        }
        for &byte in value.as_bytes() {
            if !is_url_byte(byte) {
                return Err(IssuerError::UnsupportedCharacter);
            }
        }

        Ok(Issuer(value.to_owned()))
    }

    /// Returns the path component of the issuer identifier.
    ///
    /// The value is an empty string when the issuer carries no path, `/` when
    /// the path is the root, and the stored bytes from the first slash after
    /// the authority to the end otherwise.
    ///
    /// # Security invariant
    ///
    /// The value is a suffix of the stored bytes and is never normalized, so a
    /// route that is built from it serves the path that the operator
    /// configured. A trailing slash, an empty segment, and a percent-encoded
    /// octet stay as they were written, so the issuer member, the endpoint
    /// URLs, and the route table all derive from one string.
    ///
    /// ```
    /// # use carozo::Issuer;
    /// let issuer = Issuer::parse("https://example.com/tenant").unwrap();
    /// assert_eq!(issuer.path(), "/tenant");
    /// assert_eq!(Issuer::parse("https://example.com").unwrap().path(), "");
    /// ```
    #[must_use]
    pub fn path(&self) -> &str {
        uri::parse(&self.0).map_or("", |parsed| parsed.path)
    }

    /// Returns the issuer identifier as a string slice.
    ///
    /// # Security invariant
    ///
    /// The slice is the accepted value, so a caller that compares it performs
    /// the exact comparison that redirect matching and mix-up defence require.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Derives the canonical URL for one protocol [`Endpoint`] under this
    /// issuer.
    ///
    /// Trailing slash bytes on the issuer are trimmed before appending the
    /// endpoint path, so an issuer ending in `/` produces a single path
    /// separator instead of a doubled slash. The stored issuer identifier
    /// itself never changes.
    ///
    /// # Security invariant
    ///
    /// Every discovery metadata URL and every DPoP `htu` comparison derives
    /// from this single builder, so advertised endpoint URLs and verified
    /// target URIs always match identically.
    ///
    /// ```
    /// # use carozo::{Endpoint, Issuer};
    /// let issuer = Issuer::parse("https://example.com/").expect("an https issuer");
    /// assert_eq!(
    ///     issuer.endpoint_url(Endpoint::Token),
    ///     "https://example.com/oauth2/token",
    /// );
    /// ```
    #[must_use]
    pub fn endpoint_url(&self, endpoint: Endpoint) -> String {
        let base = self.0.trim_end_matches('/');
        let path = endpoint.path();
        let mut url = String::with_capacity(base.len() + path.len());
        url.push_str(base);
        url.push_str(path);
        url
    }
}

/// Canonical OAuth 2.1 and OpenID Connect protocol endpoints served under an
/// [`Issuer`].
///
/// # Security invariant
///
/// Closed enum owning every canonical endpoint path string so discovery
/// metadata publication, DPoP `htu` verification, and route adapters share one
/// authoritative path table with zero duplicated path literals.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Endpoint {
    /// Interactive OAuth 2.1 authorization endpoint (`/oauth2/authorize`).
    Authorize,
    /// Pushed Authorization Request endpoint (`/oauth2/par`).
    Par,
    /// Token issuance and refresh endpoint (`/oauth2/token`).
    Token,
    /// Token revocation endpoint (`/oauth2/revoke`).
    Revocation,
    /// Token introspection endpoint (`/oauth2/introspect`).
    Introspection,
    /// OpenID Connect UserInfo endpoint (`/oauth2/userinfo`).
    Userinfo,
    /// OpenID Connect RP-initiated end-session endpoint (`/oauth2/session/end`).
    EndSession,
    /// JSON Web Key Set publication endpoint (`/oauth2/jwks`).
    Jwks,
}

impl Endpoint {
    /// Returns the canonical absolute path for this protocol endpoint.
    ///
    /// # Security invariant
    ///
    /// Always starts with a single `/` and contains only fixed ASCII path
    /// segments, so joining it to a trimmed [`Issuer`] never introduces double
    /// slashes or untrusted characters.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Endpoint::Authorize => "/oauth2/authorize",
            Endpoint::Par => "/oauth2/par",
            Endpoint::Token => "/oauth2/token",
            Endpoint::Revocation => "/oauth2/revoke",
            Endpoint::Introspection => "/oauth2/introspect",
            Endpoint::Userinfo => "/oauth2/userinfo",
            Endpoint::EndSession => "/oauth2/session/end",
            Endpoint::Jwks => "/oauth2/jwks",
        }
    }
}

impl fmt::Display for Issuer {
    /// Writes the issuer identifier exactly as it was accepted.
    ///
    /// # Security invariant
    ///
    /// The written value equals [`Issuer::as_str`], so a discovery document
    /// that renders this type publishes the same bytes that the token claim
    /// carries.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for Issuer {
    type Err = IssuerError;

    /// Parses an issuer identifier, with the rules of [`Issuer::parse`].
    fn from_str(value: &str) -> Result<Issuer, IssuerError> {
        Issuer::parse(value)
    }
}

/// The reason that an issuer identifier was refused.
///
/// Each variant names a property that the accepted value must have. The
/// rendering carries no part of the rejected value, so a message from this type
/// cannot echo attacker-controlled text back to a client.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum IssuerError {
    /// The value is empty.
    #[error("the issuer identifier is empty")]
    Empty,
    /// The value is not an absolute URL with an authority part.
    #[error("the issuer identifier is not an absolute URL")]
    NotAbsolute,
    /// The scheme is neither `http` nor `https`.
    #[error("the issuer identifier does not use the http or https scheme")]
    UnsupportedScheme,
    /// The scheme is `http`, which a deployment that serves TLS refuses.
    #[error(
        "the issuer identifier uses the http scheme, and the listener serves no cleartext transport"
    )]
    InsecureScheme,
    /// The value carries a userinfo part.
    #[error("the issuer identifier carries a userinfo part")]
    UserInfo,
    /// The value carries a query.
    #[error("the issuer identifier carries a query")]
    Query,
    /// The value carries a fragment.
    #[error("the issuer identifier carries a fragment")]
    Fragment,
    /// The authority names no host.
    #[error("the issuer identifier names no host")]
    EmptyHost,
    /// The authority is malformed, such as an unterminated internet protocol
    /// literal.
    #[error("the issuer identifier names a malformed host")]
    MalformedHost,
    /// The port is not a number in the range 1 to 65535.
    #[error("the issuer identifier carries a port outside the range 1 to 65535")]
    InvalidPort,
    /// A byte falls outside the URL character set.
    #[error("the issuer identifier contains a character that a URL cannot carry")]
    UnsupportedCharacter,
}

/// Reports whether a byte can appear in a URL with no query and no fragment.
///
/// The set is the RFC 3986 character set: the unreserved characters, the
/// sub-delimiters, the percent sign, and the general delimiters other than `?`
/// and `#`. A space, a control byte, a backslash, a quotation mark, an angle
/// bracket, a brace, a pipe, a caret, and a backtick are absent, because each
/// one either ends a URL in a lenient parser or invites a rendering difference
/// between two parsers.
const fn is_url_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b':'
            | b'/'
            | b'['
            | b']'
            | b'@'
            | b'%'
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn accepted(value: &str) -> String {
        let issuer = Issuer::parse(value).unwrap_or_else(|error| {
            panic!("the value {value:?} must be accepted, and it was refused with {error}")
        });
        assert_eq!(
            issuer.as_str(),
            value,
            "the accepted value is not normalized"
        );
        assert_eq!(issuer.to_string(), value, "the rendered value differs");
        assert_eq!(Issuer::parse(&issuer.to_string()), Ok(issuer));
        value.to_owned()
    }

    fn refused(value: &str) {
        let result = Issuer::parse(value);
        assert!(
            result.is_err(),
            "the value {value:?} must be refused, and it was accepted"
        );
    }

    #[test]
    fn accepts_https_with_any_host() {
        accepted("https://example.com");
        accepted("https://example.com/");
        accepted("https://example.com/tenant");
        accepted("https://example.com:1");
        accepted("https://example.com:8443");
        accepted("https://example.com:65535");
        accepted("https://example.com/a~b");
        accepted("https://example.com/%7Euser");
        accepted("https://xn--bcher-kva.example");
        accepted("https://[2001:db8::1]:443");
        accepted("HTTPS://EXAMPLE.COM");
    }

    #[test]
    fn refuses_every_cleartext_issuer() {
        refused("http://example.com");
        refused("http://example.com:8080");
        refused("http://192.168.0.1");
        refused("http://10.0.0.1");
        refused("http://0.0.0.0");
        refused("http://127.0.0.1");
        refused("http://127.0.0.1:8080");
        refused("http://127.255.255.254:8080");
        refused("http://localhost");
        refused("http://LOCALHOST:8080");
        refused("http://[::1]");
        refused("http://127.1");
        refused("http://2130706433");
        refused("http://[::ffff:127.0.0.1]");
        refused("http://localhost.example.com");
    }

    #[test]
    fn refuses_a_value_that_is_not_an_absolute_url() {
        refused("");
        refused("example.com");
        refused("/issuer");
        refused("//example.com");
        refused("https:/example.com");
        refused("https:example.com");
        refused("https://");
        refused("https:///tenant");
    }

    #[test]
    fn refuses_an_unsupported_scheme() {
        refused("ftp://example.com");
        refused("urn:example:issuer");
        refused("1https://example.com");
    }

    #[test]
    fn refuses_the_parts_that_the_issuer_must_not_carry() {
        assert_eq!(
            Issuer::parse("https://user@example.com"),
            Err(IssuerError::UserInfo)
        );
        assert_eq!(
            Issuer::parse("https://user:secret@example.com"),
            Err(IssuerError::UserInfo)
        );
        assert_eq!(
            Issuer::parse("https://example.com?tenant=1"),
            Err(IssuerError::Query)
        );
        assert_eq!(
            Issuer::parse("https://example.com/tenant?x=1"),
            Err(IssuerError::Query)
        );
        assert_eq!(
            Issuer::parse("https://example.com#fragment"),
            Err(IssuerError::Fragment)
        );
        assert_eq!(
            Issuer::parse("https://example.com/#fragment"),
            Err(IssuerError::Fragment)
        );
    }

    #[test]
    fn refuses_an_empty_or_malformed_host() {
        assert_eq!(Issuer::parse("https://:443"), Err(IssuerError::EmptyHost));
        assert_eq!(Issuer::parse("https://[]"), Err(IssuerError::MalformedHost));
        assert_eq!(
            Issuer::parse("https://[127.0.0.1]"),
            Err(IssuerError::MalformedHost)
        );
        assert_eq!(
            Issuer::parse("https://[::1"),
            Err(IssuerError::MalformedHost)
        );
        assert_eq!(
            Issuer::parse("https://example.com:"),
            Err(IssuerError::InvalidPort)
        );
        assert_eq!(
            Issuer::parse("https://example.com:0"),
            Err(IssuerError::InvalidPort)
        );
        assert_eq!(
            Issuer::parse("https://example.com:0443"),
            Err(IssuerError::InvalidPort)
        );
        assert_eq!(
            Issuer::parse("https://example.com:123456"),
            Err(IssuerError::InvalidPort)
        );
        assert_eq!(
            Issuer::parse("https://example.com:99999"),
            Err(IssuerError::InvalidPort)
        );
        assert_eq!(
            Issuer::parse("https://example.com:8o80"),
            Err(IssuerError::InvalidPort)
        );
    }

    #[test]
    fn the_path_is_the_stored_suffix_after_the_authority() {
        for (value, expected) in [
            ("https://example.com", ""),
            ("https://example.com/", "/"),
            ("https://example.com/tenant", "/tenant"),
            ("https://example.com/tenant/", "/tenant/"),
            ("https://example.com:8443/tenant", "/tenant"),
            ("https://[2001:db8::1]/tenant", "/tenant"),
        ] {
            let issuer = Issuer::parse(value).expect("the value is an accepted issuer");
            assert_eq!(issuer.path(), expected, "the path of the value {value}");
        }
    }

    #[test]
    fn endpoint_url_strips_trailing_slashes_for_every_endpoint() {
        let cases = [
            (Endpoint::Authorize, "/oauth2/authorize"),
            (Endpoint::Par, "/oauth2/par"),
            (Endpoint::Token, "/oauth2/token"),
            (Endpoint::Revocation, "/oauth2/revoke"),
            (Endpoint::Introspection, "/oauth2/introspect"),
            (Endpoint::Userinfo, "/oauth2/userinfo"),
            (Endpoint::EndSession, "/oauth2/session/end"),
            (Endpoint::Jwks, "/oauth2/jwks"),
        ];
        for (raw, expected_base) in [
            ("https://example.com", "https://example.com"),
            ("https://example.com/", "https://example.com"),
            ("https://example.com///", "https://example.com"),
            ("https://example.com/tenant", "https://example.com/tenant"),
            ("https://example.com/tenant/", "https://example.com/tenant"),
        ] {
            let issuer = Issuer::parse(raw).expect("valid issuer");
            for (endpoint, expected_path) in cases {
                assert_eq!(endpoint.path(), expected_path);
                let url = issuer.endpoint_url(endpoint);
                assert_eq!(url, format!("{expected_base}{expected_path}"));
                let after_scheme = url
                    .strip_prefix("https://")
                    .expect("endpoint URL keeps https scheme");
                assert!(
                    !after_scheme.contains("//"),
                    "endpoint URL {url} must not contain doubled slashes"
                );
            }
        }
    }

    #[test]
    fn refuses_a_character_outside_the_url_set() {
        refused("https://exa mple.com");
        refused("https://example.com/tenant name");
        refused("https://example.com\\tenant");
        refused("https://example.com/<script>");
        refused("https://example.com/\"quoted\"");
        refused("https://exämple.com");
        refused("https://example.com\n");
    }

    /// A host made of lower-case letters, digits, and hyphens.
    fn host_strategy() -> impl Strategy<Value = String> {
        let alphabet: Vec<char> = ('a'..='z')
            .chain('0'..='9')
            .chain(core::iter::once('-'))
            .collect();
        proptest::collection::vec(proptest::sample::select(alphabet), 1..=21)
            .prop_map(|characters| characters.into_iter().collect())
    }

    /// A path made of the characters that a path segment can carry.
    fn path_strategy() -> impl Strategy<Value = String> {
        let alphabet: Vec<char> = ('a'..='z')
            .chain('0'..='9')
            .chain(['/', '_', '~', '-', '.'])
            .collect();
        proptest::collection::vec(proptest::sample::select(alphabet), 0..=20)
            .prop_map(|characters| characters.into_iter().collect())
    }

    proptest! {
        // Only the https scheme is accepted, and an accepted value survives
        // Display unchanged.
        #[test]
        fn acceptance_follows_the_scheme_rule(
            secure in any::<bool>(),
            host in host_strategy(),
            port in proptest::option::of(1u16..=65_535u16),
            path in proptest::option::of(path_strategy()),
        ) {
            let scheme = if secure { "https" } else { "http" };
            let mut value = format!("{scheme}://{host}");
            if let Some(port) = port {
                value.push(':');
                value.push_str(&port.to_string());
            }
            if let Some(path) = path {
                value.push('/');
                value.push_str(&path);
            }

            let expected = secure;
            let parsed = Issuer::parse(&value);
            prop_assert_eq!(parsed.is_ok(), expected, "value: {}", value);
            if let Ok(issuer) = parsed {
                prop_assert_eq!(issuer.as_str(), value.as_str());
                prop_assert_eq!(issuer.to_string(), value);
                prop_assert_eq!(Issuer::parse(&issuer.to_string()), Ok(issuer));
            }
        }

        // The path is the suffix that starts at the first slash after the
        // authority, and it is empty when the issuer carries no path.
        #[test]
        fn the_path_starts_at_the_first_slash_after_the_authority(
            host in host_strategy(),
            port in proptest::option::of(1u16..=65_535u16),
            path in proptest::option::of(path_strategy()),
        ) {
            let mut value = format!("https://{host}");
            if let Some(port) = port {
                value.push(':');
                value.push_str(&port.to_string());
            }
            let expected = match path {
                Some(path) => {
                    value.push('/');
                    value.push_str(&path);
                    format!("/{path}")
                }
                None => String::new(),
            };
            let issuer = Issuer::parse(&value).expect("an https issuer is accepted");
            prop_assert_eq!(issuer.path(), expected.as_str());
            prop_assert!(issuer.as_str().ends_with(issuer.path()));
        }

        // An accepted value never carries a query, a fragment, or userinfo, and
        // it always names a scheme.
        #[test]
        fn an_accepted_value_never_carries_a_refused_part(
            text in proptest::collection::vec(
                proptest::sample::select(
                    b"abcHTTPS:/?@#%[]{}.~!$&'()*+,;=0123456789-_\x20\x00\\<>\"".to_vec(),
                ),
                0..40,
            ),
        ) {
            let value = String::from_utf8(text).expect("the alphabet is ASCII");
            if let Ok(issuer) = Issuer::parse(&value) {
                let stored = issuer.as_str();
                prop_assert!(!stored.contains('?'));
                prop_assert!(!stored.contains('#'));
                prop_assert!(!stored.contains('@'));
                prop_assert!(stored.len() >= 8);
                let lower = stored.to_ascii_lowercase();
                prop_assert!(lower.starts_with("http://") || lower.starts_with("https://"));
            }
        }
    }
}
