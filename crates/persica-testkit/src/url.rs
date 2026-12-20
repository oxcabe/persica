//! A splitter for the absolute URLs that discovery metadata publishes.
//!
//! The splitter exists so that an origin comparison needs no dependency and no
//! percent decoding. RFC 3986 defines five components, and the checker needs
//! three of them: the scheme, the authority, and whether a query or a fragment
//! is present.
//!
//! # Security invariant
//!
//! The splitter compares bytes and decodes nothing, so an encoded delimiter
//! cannot change the component that a value names. It refuses a value with no
//! scheme or no authority, so a relative reference never reaches an origin
//! comparison. It lowercases only the scheme and the host, which are case
//! insensitive, and it treats an absent port and the default port of the scheme
//! as equal, so a value that names a different port never compares equal to the
//! issuer.

/// The components of one absolute URL.
///
/// # Security invariant
///
/// Every field borrows from the input and no field is normalized except by the
/// accessor that states the normalization. A caller that compares two values
/// therefore compares what the document published rather than a rewritten form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Url<'a> {
    /// The scheme, in the case that the value used.
    scheme: &'a str,
    /// The user information, when the authority carries it.
    userinfo: Option<&'a str>,
    /// The host, without brackets and without the port.
    host: &'a str,
    /// The port, when the authority names it.
    port: Option<&'a str>,
    /// The path, which can be empty.
    path: &'a str,
    /// The query, when the value carries one.
    query: Option<&'a str>,
    /// The fragment, when the value carries one.
    fragment: Option<&'a str>,
}

impl<'a> Url<'a> {
    /// Splits an absolute URL into its components.
    ///
    /// # Security invariant
    ///
    /// The function returns `None` when the value carries no valid scheme, no
    /// authority, or a port that is not decimal digits, so a value that a
    /// lenient parser would accept as a URL never reaches a comparison. It
    /// performs no decoding, so the components are the bytes that the value
    /// carries.
    #[must_use]
    pub fn parse(value: &'a str) -> Option<Url<'a>> {
        let (scheme, rest) = value.split_once("://")?;
        if !is_scheme(scheme) {
            return None;
        }
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() {
            return None;
        }
        let rest = &rest[authority_end..];
        let (before_fragment, fragment) = match rest.find('#') {
            Some(index) => (&rest[..index], Some(&rest[index + 1..])),
            None => (rest, None),
        };
        let (path, query) = match before_fragment.find('?') {
            Some(index) => (
                &before_fragment[..index],
                Some(&before_fragment[index + 1..]),
            ),
            None => (before_fragment, None),
        };
        let (userinfo, host, port) = split_authority(authority)?;
        Some(Url {
            scheme,
            userinfo,
            host,
            port,
            path,
            query,
            fragment,
        })
    }

    /// Returns the scheme in the case that the value used.
    ///
    /// # Security invariant
    ///
    /// The value is the published bytes, so a caller that compares it with
    /// `https` states which comparison it intends.
    #[must_use]
    pub fn scheme(&self) -> &'a str {
        self.scheme
    }

    /// Returns the host without brackets and without the port.
    ///
    /// # Security invariant
    ///
    /// The value is an IPv4 address, a bracketed IPv6 address, or a registered
    /// name. It is never a path segment, because the splitter ended the
    /// authority at the first delimiter.
    #[must_use]
    pub fn host(&self) -> &'a str {
        self.host
    }

    /// Returns the port when the authority names one.
    ///
    /// # Security invariant
    ///
    /// The value is decimal digits only, and it is absent when the authority
    /// carries no port.
    #[must_use]
    pub fn port(&self) -> Option<&'a str> {
        self.port
    }

    /// Returns the path, which can be empty.
    ///
    /// # Security invariant
    ///
    /// The value carries neither a query nor a fragment, so a caller that
    /// builds a request target cannot smuggle one component into another.
    #[must_use]
    pub fn path(&self) -> &'a str {
        self.path
    }

    /// Reports whether the value carries a query.
    ///
    /// # Security invariant
    ///
    /// A query of zero length counts as a query, so a trailing question mark is
    /// never treated as absent.
    #[must_use]
    pub fn has_query(&self) -> bool {
        self.query.is_some()
    }

    /// Reports whether the value carries a fragment.
    ///
    /// # Security invariant
    ///
    /// A fragment of zero length counts as a fragment, so a trailing number
    /// sign is never treated as absent.
    #[must_use]
    pub fn has_fragment(&self) -> bool {
        self.fragment.is_some()
    }

    /// Returns the request target for this URL, which is the path and the
    /// query.
    ///
    /// # Security invariant
    ///
    /// The value is the path followed by the query when one is present, and the
    /// path is `/` when the URL carries none. The fragment never reaches a
    /// request target, because a fragment is client side and never travels on
    /// the wire.
    #[must_use]
    pub fn request_target(&self) -> String {
        let path = if self.path.is_empty() { "/" } else { self.path };
        match self.query {
            Some(query) => format!("{path}?{query}"),
            None => path.to_owned(),
        }
    }

    /// Returns the host and port in the form that a `Host` header carries.
    ///
    /// # Security invariant
    ///
    /// An IPv6 host is bracketed again, so the header names one host. The port
    /// is omitted when the URL names no port or the default port of the scheme,
    /// so the header states the origin and nothing more.
    #[must_use]
    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.to_owned()
        };
        match self.port {
            Some(port) if !is_default_port(self.scheme, port) => format!("{host}:{port}"),
            _ => host,
        }
    }

    /// Returns the origin as a normalized string, which is the scheme, the user
    /// information, the host, and the port.
    ///
    /// # Security invariant
    ///
    /// The scheme and the host are lowercased because both are case
    /// insensitive, and the default port of the scheme is dropped because an
    /// absent port and the default name one origin. Every other byte is
    /// preserved, so a different user, host, or port produces a different
    /// string.
    #[must_use]
    pub fn origin(&self) -> String {
        let scheme = self.scheme.to_ascii_lowercase();
        let host = if self.host.contains(':') {
            format!("[{}]", self.host.to_ascii_lowercase())
        } else {
            self.host.to_ascii_lowercase()
        };
        let userinfo = match self.userinfo {
            Some(userinfo) => format!("{userinfo}@"),
            None => String::new(),
        };
        let port = match self.port {
            Some(port) if !is_default_port(&scheme, port) => format!(":{port}"),
            _ => String::new(),
        };
        format!("{scheme}://{userinfo}{host}{port}")
    }
}

/// Splits an authority into user information, host, and port.
///
/// # Security invariant
///
/// The function returns `None` when the port is not decimal digits or when the
/// host is empty, so a value that names no host cannot reach an origin
/// comparison. The host is returned without brackets.
fn split_authority(authority: &str) -> Option<(Option<&str>, &str, Option<&str>)> {
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((userinfo, host_port)) => (Some(userinfo), host_port),
        None => (None, authority),
    };
    if let Some(rest) = host_port.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        if host.is_empty() || !is_port(port) {
            return None;
        }
        return Some((userinfo, host, port));
    }
    let (host, port) = match host_port.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (host_port, None),
    };
    if host.is_empty() || !is_port(port) {
        return None;
    }
    Some((userinfo, host, port))
}

/// Reports whether a scheme is valid under RFC 3986 section 3.1.
///
/// # Security invariant
///
/// The function accepts one leading ASCII letter and then letters, digits,
/// plus, hyphen, and period. Any other byte makes the scheme invalid, so a
/// value such as `javascript` used as a path is refused rather than read as a
/// scheme.
fn is_scheme(value: &str) -> bool {
    let mut bytes = value.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

/// Reports whether a port is a valid unsigned 16-bit decimal port number.
///
/// # Security invariant
///
/// An absent port is valid. A present port is valid only when every byte is an
/// ASCII decimal digit and the value parses as a `u16` (`<= 65535`), so values
/// such as `80x` or `70000` are refused rather than truncated.
fn is_port(port: Option<&str>) -> bool {
    port.is_none_or(|value| {
        !value.is_empty()
            && value.bytes().all(|byte| byte.is_ascii_digit())
            && value.parse::<u16>().is_ok()
    })
}

/// Reports whether a port is the default for a scheme.
///
/// # Security invariant
///
/// The function returns true only for port 80 on HTTP and port 443 on HTTPS, so
/// no other port pair is ever treated as one origin.
fn is_default_port(scheme: &str, port: &str) -> bool {
    (scheme.eq_ignore_ascii_case("http") && port == "80")
        || (scheme.eq_ignore_ascii_case("https") && port == "443")
}

#[cfg(test)]
mod tests {
    use super::Url;

    #[test]
    fn splits_the_parts_of_an_absolute_url() {
        let url = Url::parse("http://127.0.0.1:8080/oauth2/token?x=1#f").expect("the URL splits");
        assert_eq!(url.scheme(), "http");
        assert_eq!(url.host(), "127.0.0.1");
        assert_eq!(url.port(), Some("8080"));
        assert_eq!(url.path(), "/oauth2/token");
        assert!(url.has_query());
        assert!(url.has_fragment());
        assert_eq!(url.request_target(), "/oauth2/token?x=1");
    }

    #[test]
    fn refuses_a_value_without_a_scheme_or_an_authority() {
        assert!(Url::parse("/oauth2/token").is_none());
        assert!(Url::parse("urn:example:token").is_none());
        assert!(Url::parse("http://").is_none());
        assert!(Url::parse("http://host:80x/path").is_none());
        assert!(Url::parse("http://host:65536/path").is_none());
        assert!(Url::parse("http://host:999999/path").is_none());
        assert!(Url::parse("1http://host/path").is_none());
        assert!(Url::parse("http://host:65535/path").is_some());
    }

    #[test]
    fn normalizes_only_the_scheme_host_and_default_port() {
        let upper = Url::parse("HTTP://Example.COM:80/token").expect("the URL splits");
        let plain = Url::parse("http://example.com/token").expect("the URL splits");
        assert_eq!(upper.origin(), plain.origin());
        let other = Url::parse("http://example.com:8080/token").expect("the URL splits");
        assert_ne!(upper.origin(), other.origin());
    }

    #[test]
    fn brackets_an_ipv6_host_in_the_host_header() {
        let url = Url::parse("http://[::1]:8080/token").expect("the URL splits");
        assert_eq!(url.host_header(), "[::1]:8080");
        assert_eq!(url.request_target(), "/token");
    }
}
