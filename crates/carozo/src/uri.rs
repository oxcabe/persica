//! Linear byte scanner for absolute uniform resource identifiers (URIs) and
//! canonical HTTP origins.
//!
//! This module owns syntax parsing for every URI and origin value in
//! `carozo`: resource audiences, issuer identifiers, redirect URIs, DPoP
//! target URIs, and CORS or WebAuthn origins. Each domain type applies its own
//! policy rules on top of [`ParsedUri`], so host parsing, bracketed IPv6
//! literal validation and canonicalization, canonical port checks, and
//! whitespace rejection live in one place.

use core::fmt::Write as _;
use core::net::Ipv6Addr;
use core::str::FromStr;
use std::borrow::Cow;

use thiserror::Error;

/// The longest origin string that [`parse_canonical_origin`] accepts, in bytes.
///
/// A scheme, a host, and a port are each short, so this bound refuses a padded
/// header before parsing reaches host validation.
pub const MAX_ORIGIN_BYTES: usize = 256;

/// The validated structural components of one absolute URI with an authority.
///
/// # Security invariant
///
/// Constructed exclusively by [`parse_absolute_uri`] after rejecting control
/// bytes, whitespace, userinfo, empty hosts, malformed bracketed IPv6
/// literals, and non-canonical or out-of-range ports. Every slice borrows
/// directly from the input URI with zero allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedUri<'a> {
    /// The scheme, without the `://` delimiter.
    pub(crate) scheme: &'a str,
    /// The authority component (`host` or `host:port`) without userinfo.
    pub(crate) authority: &'a str,
    /// The host, including brackets for an IPv6 literal.
    pub(crate) host: &'a str,
    /// The validated IPv6 address when `host` is a bracketed IPv6 literal.
    pub(crate) ipv6: Option<Ipv6Addr>,
    /// The canonical port number in the range `1..=65535`, when present.
    pub(crate) port: Option<u16>,
    /// The path component, which is empty when the authority ends the URI or
    /// precedes `?` or `#` directly.
    pub(crate) path: &'a str,
    /// The query component after `?` and before `#`, when `?` is present.
    pub(crate) query: Option<&'a str>,
    /// The fragment component after `#`, when `#` is present.
    pub(crate) fragment: Option<&'a str>,
    /// The exact slice spanning the path and any `?query`, excluding `#fragment`.
    pub(crate) path_and_query: &'a str,
}

impl<'a> ParsedUri<'a> {
    /// Returns the URI scheme without the `://` delimiter.
    #[must_use]
    pub const fn scheme(&self) -> &'a str {
        self.scheme
    }

    /// Returns the authority slice (`host` or `host:port`) without userinfo.
    #[must_use]
    pub const fn authority(&self) -> &'a str {
        self.authority
    }

    /// Returns the host slice, retaining square brackets for an IPv6 literal.
    #[must_use]
    pub const fn host(&self) -> &'a str {
        self.host
    }

    /// Returns the host slice with surrounding `[` and `]` brackets removed
    /// when the host is an IPv6 literal.
    #[must_use]
    pub fn unbracketed_host(&self) -> &'a str {
        if self.ipv6.is_some() {
            self.host
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
                .unwrap_or(self.host)
        } else {
            self.host
        }
    }

    /// Returns the validated [`Ipv6Addr`] when the host is a bracketed IPv6
    /// literal.
    #[must_use]
    pub const fn ipv6(&self) -> Option<Ipv6Addr> {
        self.ipv6
    }

    /// Returns the explicit canonical port (`1..=65535`), when present.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// Returns the path slice, which is empty when no path separator appears
    /// after the authority.
    #[must_use]
    pub const fn path(&self) -> &'a str {
        self.path
    }

    /// Returns the query slice after `?` and before `#`, when present.
    #[must_use]
    pub const fn query(&self) -> Option<&'a str> {
        self.query
    }

    /// Returns the fragment slice after `#`, when present.
    #[must_use]
    pub const fn fragment(&self) -> Option<&'a str> {
        self.fragment
    }

    /// Returns the exact raw slice spanning the path and optional `?query`,
    /// excluding any `#fragment`.
    #[must_use]
    pub const fn path_and_query(&self) -> &'a str {
        self.path_and_query
    }

    /// Returns an origin-form request target (`path` plus optional `?query`)
    /// guaranteed to begin with `/`.
    ///
    /// For URIs that omit an explicit path (such as `https://idp.example` or
    /// `https://idp.example?v=1`), inserts a leading `/` so HTTP/1.1 request
    /// lines and HTTP/2 `:path` pseudo-headers always start with `/`.
    #[must_use]
    pub fn origin_form_target(&self) -> Cow<'a, str> {
        if self.path.is_empty() {
            match self.query {
                Some(query) => Cow::Owned(format!("/?{query}")),
                None => Cow::Borrowed("/"),
            }
        } else {
            Cow::Borrowed(self.path_and_query)
        }
    }
}

/// The reason that [`parse_canonical_origin`] refused an origin string.
///
/// # Security invariant
///
/// Each variant names one structural rule and carries no received text, so a
/// startup or runtime error never discloses untrusted input.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum OriginError {
    /// The value is empty or longer than [`MAX_ORIGIN_BYTES`].
    #[error("the origin must be from one to 256 bytes")]
    Length,
    /// The scheme is absent or is not `http` or `https`.
    #[error("the origin must start with http:// or https://")]
    Scheme,
    /// The host is absent or malformed.
    #[error("the origin must name a valid host")]
    Host,
    /// The value carries a port that is absent, has a leading zero, or falls
    /// outside `1..=65535`.
    #[error("the port must be a count from 1 to 65535")]
    Port,
    /// The value carries a path, a query, a fragment, or a userinfo component.
    #[error("the origin must carry no path, query, fragment, or userinfo component")]
    Component,
}

/// The structural reason that [`parse_absolute_uri`] refused an input string.
///
/// # Security invariant
///
/// Carries zero input bytes so diagnostics never echo untrusted URI strings.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum UriError {
    /// The input is empty.
    #[error("the URI is empty")]
    Empty,
    /// The input contains ASCII whitespace or an ASCII control byte
    /// (`0x00..=0x20` or `0x7f`).
    #[error("the URI carries a forbidden whitespace or control byte")]
    ForbiddenByte,
    /// The input lacks a valid scheme followed by `://`.
    #[error("the URI is not an absolute URI with a scheme and authority")]
    NotAbsolute,
    /// The authority carries a userinfo component (`@`).
    #[error("the URI must not carry a userinfo component")]
    UserInfo,
    /// The authority carries no host.
    #[error("the URI carries an empty host")]
    EmptyHost,
    /// The host is malformed, such as an invalid bracketed IPv6 literal.
    #[error("the URI carries a malformed host")]
    MalformedHost,
    /// The port is empty, carries a leading zero, or falls outside `1..=65535`.
    #[error("the URI carries an invalid port")]
    InvalidPort,
}

/// Scans an absolute URI with an authority in one linear byte pass.
///
/// # Security invariant
///
/// Rejects empty input, ASCII whitespace and control bytes (`0x00..=0x20` and
/// `0x7f`), missing or malformed schemes, userinfo components, empty hosts,
/// invalid bracketed IPv6 literals, and non-canonical or out-of-range ports
/// in strict linear time with zero regular expressions.
///
/// # Error Conditions
///
/// Returns [`UriError`] when any structural rule fails.
pub fn parse_absolute_uri(value: &str) -> Result<ParsedUri<'_>, UriError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return Err(UriError::Empty);
    }
    for &byte in bytes {
        if byte <= 0x20 || byte == 0x7f {
            return Err(UriError::ForbiddenByte);
        }
    }

    if !bytes[0].is_ascii_alphabetic() {
        return Err(UriError::NotAbsolute);
    }
    let mut index = 1;
    while index < bytes.len() && is_scheme_byte(bytes[index]) {
        index += 1;
    }
    let scheme = &value[..index];
    if bytes.get(index..index + 3) != Some(b"://".as_slice()) {
        return Err(UriError::NotAbsolute);
    }
    index += 3;

    let authority_start = index;
    while index < bytes.len() && !matches!(bytes[index], b'/' | b'?' | b'#') {
        index += 1;
    }
    let authority = &value[authority_start..index];
    if authority.is_empty() {
        return Err(UriError::EmptyHost);
    }
    if authority.as_bytes().contains(&b'@') {
        return Err(UriError::UserInfo);
    }
    let (host, ipv6, port) = parse_authority(authority)?;

    let tail_start = index;
    while index < bytes.len() && !matches!(bytes[index], b'?' | b'#') {
        index += 1;
    }
    let path = &value[tail_start..index];

    let query = if bytes.get(index) == Some(&b'?') {
        index += 1;
        let query_start = index;
        while index < bytes.len() && bytes[index] != b'#' {
            index += 1;
        }
        Some(&value[query_start..index])
    } else {
        None
    };

    let path_and_query = &value[tail_start..index];

    let fragment = if bytes.get(index) == Some(&b'#') {
        Some(&value[index + 1..])
    } else {
        None
    };

    Ok(ParsedUri {
        scheme,
        authority,
        host,
        ipv6,
        port,
        path,
        query,
        fragment,
        path_and_query,
    })
}

/// Crate-internal shorthand for [`parse_absolute_uri`].
pub(crate) use parse_absolute_uri as parse;

/// Resolves an HTTP scheme case-insensitively into its canonical lowercase
/// spelling and default port.
pub(crate) fn canonical_http_scheme(scheme: &str) -> Option<(&'static str, u16)> {
    if scheme.eq_ignore_ascii_case("https") {
        Some(("https", 443))
    } else if scheme.eq_ignore_ascii_case("http") {
        Some(("http", 80))
    } else {
        None
    }
}

/// Parses one RFC 6454 HTTP or HTTPS origin into its canonical serialization.
///
/// The accepted shape is `scheme://host` or `scheme://host:port`, where the
/// scheme is `http` or `https`, the host is a domain name, an IPv4 literal, or
/// a bracketed IPv6 literal, and the port is a canonical decimal number from 1
/// to 65535. A path, a query, a fragment, and a userinfo component are refused.
///
/// # Security invariant
///
/// Delegates structural authority, IPv6 literal, and canonical port parsing to
/// the single URI scanner in this module, lowercases the scheme and DNS host,
/// compresses IPv6 literals via [`Ipv6Addr`], and elides default ports (`:443`
/// for `https` and `:80` for `http`). Two spellings of the same origin
/// therefore compare equal byte for byte, and lookalike or malformed origins
/// are rejected.
///
/// # Error Conditions
///
/// Returns [`OriginError`] when `input` is empty or longer than
/// [`MAX_ORIGIN_BYTES`], carries a scheme other than `http` or `https`,
/// carries an absent or malformed host, carries an invalid port, or includes a
/// path, query, fragment, or userinfo component.
pub fn parse_canonical_origin(input: &str) -> Result<String, OriginError> {
    if input.is_empty() || input.len() > MAX_ORIGIN_BYTES {
        return Err(OriginError::Length);
    }
    let parsed = parse(input).map_err(|error| match error {
        UriError::Empty => OriginError::Length,
        UriError::NotAbsolute => OriginError::Scheme,
        UriError::UserInfo => OriginError::Component,
        UriError::EmptyHost | UriError::MalformedHost | UriError::ForbiddenByte => {
            OriginError::Host
        }
        UriError::InvalidPort => OriginError::Port,
    })?;

    let (scheme, default_port) = canonical_http_scheme(parsed.scheme).ok_or(OriginError::Scheme)?;

    if !parsed.path.is_empty() || parsed.query.is_some() || parsed.fragment.is_some() {
        return Err(OriginError::Component);
    }

    let canonical_host = if let Some(address) = parsed.ipv6 {
        format!("[{address}]")
    } else {
        canonical_dns_or_ipv4_host(parsed.host)?
    };

    let mut canonical = String::with_capacity(scheme.len() + 3 + canonical_host.len() + 6);
    canonical.push_str(scheme);
    canonical.push_str("://");
    canonical.push_str(&canonical_host);
    if let Some(port) = parsed.port
        && port != default_port
    {
        let _ = write!(canonical, ":{port}");
    }
    Ok(canonical)
}

/// Validates a DNS domain name or IPv4 host label by label and returns its
/// lowercase ASCII form.
fn canonical_dns_or_ipv4_host(host: &str) -> Result<String, OriginError> {
    if host.is_empty() || host.len() > 253 {
        return Err(OriginError::Host);
    }
    let mut count = 0usize;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(OriginError::Host);
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(OriginError::Host);
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return Err(OriginError::Host);
        }
        count += 1;
    }
    if count == 0 {
        return Err(OriginError::Host);
    }
    Ok(host.to_ascii_lowercase())
}

/// Splits an authority without userinfo into a validated host, optional parsed
/// IPv6 address, and optional canonical port.
fn parse_authority(authority: &str) -> Result<(&str, Option<Ipv6Addr>, Option<u16>), UriError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']').ok_or(UriError::MalformedHost)?;
        let inside = &rest[..close];
        let ipv6 = Ipv6Addr::from_str(inside).map_err(|_| UriError::MalformedHost)?;
        let host = &authority[..close + 2];
        let after = &rest[close + 1..];
        return if after.is_empty() {
            Ok((host, Some(ipv6), None))
        } else if let Some(raw_port) = after.strip_prefix(':') {
            Ok((host, Some(ipv6), Some(parse_port(raw_port)?)))
        } else {
            Err(UriError::MalformedHost)
        };
    }

    let (host, raw_port) = match authority.split_once(':') {
        Some((host, raw_port)) => (host, Some(raw_port)),
        None => (authority, None),
    };
    if host.is_empty() {
        return Err(UriError::EmptyHost);
    }
    if host
        .as_bytes()
        .iter()
        .any(|&byte| byte == b'[' || byte == b']')
    {
        return Err(UriError::MalformedHost);
    }
    let port = match raw_port {
        Some(raw) => Some(parse_port(raw)?),
        None => None,
    };
    Ok((host, None, port))
}

/// Parses a canonical decimal port in the range `1..=65535` with no leading zeros.
fn parse_port(raw: &str) -> Result<u16, UriError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 5 || bytes[0] == b'0' {
        return Err(UriError::InvalidPort);
    }
    let mut value: u32 = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return Err(UriError::InvalidPort);
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    u16::try_from(value).map_err(|_| UriError::InvalidPort)
}

/// Reports whether a byte can appear in a URI scheme after the first byte.
const fn is_scheme_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'-' || byte == b'.'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_component_of_an_absolute_uri() {
        let parsed = parse("HTTPS://Example.COM:8443/a/b?k=v#frag").expect("valid URI");
        assert_eq!(parsed.scheme, "HTTPS");
        assert_eq!(parsed.host, "Example.COM");
        assert_eq!(parsed.port, Some(8443));
        assert_eq!(parsed.path, "/a/b");
        assert_eq!(parsed.query, Some("k=v"));
        assert_eq!(parsed.fragment, Some("frag"));
        assert_eq!(parsed.path_and_query, "/a/b?k=v");
    }

    #[test]
    fn parses_valid_ipv6_literals_and_rejects_invalid_brackets() {
        let loopback = parse("http://[::1]:5173/cb").expect("valid IPv6 literal");
        assert_eq!(loopback.host, "[::1]");
        assert_eq!(loopback.port, Some(5173));
        assert_eq!(loopback.path, "/cb");

        assert_eq!(parse("https://[]"), Err(UriError::MalformedHost));
        assert_eq!(parse("https://[]/cb"), Err(UriError::MalformedHost));
        assert_eq!(parse("https://[::::::]"), Err(UriError::MalformedHost));
        assert_eq!(parse("https://[127.0.0.1]"), Err(UriError::MalformedHost));
        assert_eq!(
            parse("https://[127.0.0.1]:443/cb"),
            Err(UriError::MalformedHost)
        );
        assert_eq!(parse("https://[::1"), Err(UriError::MalformedHost));
        assert_eq!(parse("https://[::1]extra/cb"), Err(UriError::MalformedHost));
        assert_eq!(parse("https://example]com"), Err(UriError::MalformedHost));
    }

    #[test]
    fn requires_a_non_empty_host_and_canonical_ports() {
        assert_eq!(parse("https://"), Err(UriError::EmptyHost));
        assert_eq!(parse("https://:443"), Err(UriError::EmptyHost));
        assert_eq!(parse("https://:443/cb"), Err(UriError::EmptyHost));
        assert_eq!(parse("https:///cb"), Err(UriError::EmptyHost));

        assert_eq!(parse("https://example.com:"), Err(UriError::InvalidPort));
        assert_eq!(parse("https://example.com:0"), Err(UriError::InvalidPort));
        assert_eq!(
            parse("https://example.com:0443"),
            Err(UriError::InvalidPort)
        );
        assert_eq!(
            parse("https://example.com:65536"),
            Err(UriError::InvalidPort)
        );
        assert_eq!(
            parse("https://example.com:99999"),
            Err(UriError::InvalidPort)
        );
        assert_eq!(
            parse("https://example.com:123456"),
            Err(UriError::InvalidPort)
        );
        assert_eq!(
            parse("https://example.com:80:80"),
            Err(UriError::InvalidPort)
        );

        assert_eq!(
            parse("https://example.com:1").expect("min port").port,
            Some(1)
        );
        assert_eq!(
            parse("https://example.com:65535").expect("max port").port,
            Some(65535)
        );
    }

    #[test]
    fn rejects_whitespace_and_ascii_control_bytes() {
        for value in [
            "https://example.com/a b",
            "https://example.com/a\tb",
            "https://example.com/a\rb",
            "https://example.com/a\nb",
            "https://example.com/a\r\nb",
            "https://example.com/\x00",
            "https://example.com/\x1f",
            "https://example.com/\x7f",
            " https://example.com",
            "https://example.com ",
        ] {
            assert_eq!(parse(value), Err(UriError::ForbiddenByte), "{value:?}");
        }
    }

    #[test]
    fn canonical_origin_elides_default_ports_and_normalizes_ipv6() {
        assert_eq!(
            parse_canonical_origin("HTTPS://Client.Example:443"),
            Ok(String::from("https://client.example"))
        );
        assert_eq!(
            parse_canonical_origin("HTTP://Client.Example:80"),
            Ok(String::from("http://client.example"))
        );
        assert_eq!(
            parse_canonical_origin("HTTP://127.0.0.1:5173"),
            Ok(String::from("http://127.0.0.1:5173"))
        );
        let compressed = parse_canonical_origin("http://[::1]:5173").expect("valid IPv6 origin");
        let expanded = parse_canonical_origin("http://[::01]:5173").expect("valid IPv6 origin");
        assert_eq!(expanded, compressed);
        assert_eq!(compressed, "http://[::1]:5173");
        assert_eq!(
            parse_canonical_origin("https://[::01]:443"),
            Ok(String::from("https://[::1]"))
        );
        assert_eq!(
            parse_canonical_origin("https://[2001:0DB8::0001]"),
            Ok(String::from("https://[2001:db8::1]"))
        );
    }

    #[test]
    fn canonical_origin_rejects_malformed_hosts_components_and_schemes() {
        for bad_host in [
            "https://",
            "https://-client.example",
            "https://client..example",
            "https://[::1",
            "https://[]",
            "https://[::::::]",
            "https://[127.0.0.1]",
            "https://[127.0.0.1]:443",
        ] {
            assert_eq!(
                parse_canonical_origin(bad_host),
                Err(OriginError::Host),
                "{bad_host}"
            );
        }
        for bad_component in [
            "https://client.example/",
            "https://client.example/callback",
            "https://client.example?next=1",
            "https://client.example#top",
            "https://person@client.example",
        ] {
            assert_eq!(
                parse_canonical_origin(bad_component),
                Err(OriginError::Component),
                "{bad_component}"
            );
        }
        for bad_port in [
            "https://client.example:",
            "https://client.example:0",
            "https://client.example:0443",
            "https://client.example:65536",
            "https://client.example:8o",
        ] {
            assert_eq!(
                parse_canonical_origin(bad_port),
                Err(OriginError::Port),
                "{bad_port}"
            );
        }
        for bad_scheme in ["ftp://client.example", "client.example", "//client.example"] {
            assert_eq!(
                parse_canonical_origin(bad_scheme),
                Err(OriginError::Scheme),
                "{bad_scheme}"
            );
        }
        assert_eq!(parse_canonical_origin(""), Err(OriginError::Length));
        let oversized = format!("https://{}.example", "a".repeat(MAX_ORIGIN_BYTES));
        assert_eq!(parse_canonical_origin(&oversized), Err(OriginError::Length));
    }

    #[test]
    fn parsed_uri_accessors_expose_authority_unbracketed_host_and_origin_form_target() {
        let query_only = parse_absolute_uri("HTTPS://IDP.EXAMPLE:8443?v=1").expect("valid URI");
        assert_eq!(query_only.scheme(), "HTTPS");
        assert_eq!(query_only.authority(), "IDP.EXAMPLE:8443");
        assert_eq!(query_only.host(), "IDP.EXAMPLE");
        assert_eq!(query_only.unbracketed_host(), "IDP.EXAMPLE");
        assert_eq!(query_only.ipv6(), None);
        assert_eq!(query_only.port(), Some(8443));
        assert_eq!(query_only.path(), "");
        assert_eq!(query_only.query(), Some("v=1"));
        assert_eq!(query_only.fragment(), None);
        assert_eq!(query_only.path_and_query(), "?v=1");
        assert_eq!(query_only.origin_form_target().as_ref(), "/?v=1");

        let bare = parse_absolute_uri("https://idp.example").expect("valid URI");
        assert_eq!(bare.authority(), "idp.example");
        assert_eq!(bare.origin_form_target().as_ref(), "/");

        let ipv6 = parse_absolute_uri("https://[::1]:8443/jwks?k=1#frag").expect("valid IPv6 URI");
        assert_eq!(ipv6.authority(), "[::1]:8443");
        assert_eq!(ipv6.host(), "[::1]");
        assert_eq!(ipv6.unbracketed_host(), "::1");
        assert_eq!(ipv6.ipv6(), Some(Ipv6Addr::LOCALHOST));
        assert_eq!(ipv6.port(), Some(8443));
        assert_eq!(ipv6.path(), "/jwks");
        assert_eq!(ipv6.query(), Some("k=1"));
        assert_eq!(ipv6.fragment(), Some("frag"));
        assert_eq!(ipv6.origin_form_target().as_ref(), "/jwks?k=1");
    }
}
