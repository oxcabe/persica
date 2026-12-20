//! The parsed audience set, and the normalization that gives it one form.

use core::fmt;
use core::str::FromStr;

use thiserror::Error;

use crate::uri::{self, UriError};

/// The largest number of resource identifiers that one audience holds.
const MAX_ENTRIES: usize = 8;

/// The longest accepted resource identifier, in bytes.
const MAX_LENGTH: usize = 512;

/// One canonicalized RFC 8707 resource indicator URI.
///
/// The type shares the exact normalization rule of [`Audience`]: the scheme
/// and host are folded to lowercase, default ports (`:443` for `https` and
/// `:80` for `http`) are dropped, the path and query preserve case, and
/// fragments, userinfo components, relative references, and values exceeding
/// 512 bytes are refused.
///
/// # Security invariant
///
/// Every value passes [`ResourceUri::parse`] through the single URI scanner in
/// `uri.rs`, so RFC 9396 `locations` entries and ID-JAG `resource` claims
/// compare against [`Audience`] entries with identical canonicalization and
/// zero normalization skew.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResourceUri(String);

impl ResourceUri {
    /// Parses and canonicalizes one RFC 8707 resource indicator URI.
    ///
    /// # Security invariant
    ///
    /// Applies the exact normalization rule of [`Audience::parse`] in linear
    /// time with zero regular expressions.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AudienceError`] when `value` is empty, exceeds 512 bytes, is
    /// not an absolute URI with a host, carries userinfo or a fragment, or
    /// carries a malformed port or forbidden byte.
    pub fn parse(value: &str) -> Result<ResourceUri, AudienceError> {
        normalize(value).map(ResourceUri)
    }

    /// Returns the canonicalized resource URI string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Wraps this single resource URI as a one-entry [`Audience`].
    #[must_use]
    pub fn to_audience(&self) -> Audience {
        Audience {
            entries: vec![self.0.clone()],
        }
    }
}

impl fmt::Display for ResourceUri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ResourceUri {
    type Err = AudienceError;

    fn from_str(value: &str) -> Result<ResourceUri, AudienceError> {
        ResourceUri::parse(value)
    }
}

/// The intended recipients of a token, as a parsed set.
///
/// RFC 7519 section 4.1.3 defines the `aud` claim as an array of case-sensitive
/// strings, or one string when the token has one audience. RFC 9068 section 2.2
/// requires the claim, and RFC 9068 section 3 ties its value to the resource
/// indicator that the request names, which is an absolute URI. The type holds
/// the parsed set, so the audience and the scope set form one validated pair
/// when a token is minted.
///
/// # The Normalization Rule
///
/// Two components of a uniform resource identifier (URI) are case-insensitive,
/// and this type folds them: the scheme and the host. Every other component is
/// compared byte for byte, so the path and the query keep their case. A port
/// that equals the default of its scheme is dropped, because `https://host` and
/// `https://host:443` name one recipient. Duplicates are removed and the set is
/// sorted, so the order of the received array carries no meaning. The parser
/// refuses a fragment, a userinfo component, a relative value, and a value that
/// is not an absolute URI, because RFC 9068 section 3 names a resource
/// indicator rather than arbitrary text.
///
/// # Security invariant
///
/// The set is the only representation of the value, so two audiences compare
/// equal exactly when they name the same recipients. A token therefore cannot
/// be replayed against a resource server that its audience does not name,
/// because a resource server that compares its own identifier against the set
/// either finds it or does not, and no second spelling of the identifier
/// changes that answer. The type has no public field and no `From<String>`, so
/// a received string enters the domain only through [`Audience::parse`].
///
/// ```
/// # use carozo::Audience;
/// let audience = Audience::parse(&["https://api.example.test"]).expect("an absolute URI");
/// assert!(audience.contains("https://API.example.test:443"));
/// assert!(!audience.contains("https://api.example.test/other"));
/// ```
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Audience {
    entries: Vec<String>,
}

impl Audience {
    /// Parses the values of an audience claim.
    ///
    /// # Security invariant
    ///
    /// Every value is normalized by one function before it enters the set, so
    /// the member test and the equality test can never disagree about which
    /// recipient an entry names. The count and the length are bounded, so a
    /// received claim cannot grow the stored set without limit.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AudienceError`] when the array is empty, holds more than eight
    /// values, or holds a value that breaks the normalization rule.
    pub fn parse(values: &[&str]) -> Result<Audience, AudienceError> {
        if values.is_empty() {
            return Err(AudienceError::Empty);
        }
        if values.len() > MAX_ENTRIES {
            return Err(AudienceError::TooMany);
        }
        let mut entries: Vec<String> = Vec::with_capacity(values.len());
        for value in values {
            entries.push(normalize(value)?);
        }
        entries.sort_unstable();
        entries.dedup();
        Ok(Audience { entries })
    }

    /// Parses an audience from a non-empty slice of RFC 8707 resource URIs.
    ///
    /// # Security invariant
    ///
    /// Delegates to [`Audience::parse`] so resource indicator parameters apply
    /// the exact same absolute-URI, fragment-rejection, default-port elision,
    /// and canonical deduplication rules as registered client audiences.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AudienceError`] when `uris` is empty, exceeds eight entries,
    /// or holds any malformed resource URI.
    pub fn from_uris(uris: &[&str]) -> Result<Audience, AudienceError> {
        Audience::parse(uris)
    }

    /// Reports whether every recipient in `self` is also present in `allowed`.
    ///
    /// # Security invariant
    ///
    /// Both audiences hold sorted canonical URIs, so subset checking evaluates
    /// exact normalized recipient inclusion and prevents RFC 8707 resource
    /// widening via case variants, default ports, or duplicate parameters.
    #[must_use]
    pub fn is_subset_of(&self, allowed: &Audience) -> bool {
        self.entries
            .iter()
            .all(|entry| allowed.entries.binary_search(entry).is_ok())
    }

    /// Parses an audience that carries one value.
    ///
    /// RFC 7519 section 4.1.3 permits a single string where the array would
    /// hold one entry. The result equals [`Audience::parse`] over a one-element
    /// array, so the two received forms have one representation.
    ///
    /// # Security invariant
    ///
    /// The function applies the same normalization as [`Audience::parse`], so a
    /// received single value cannot bypass a rule that the array form applies.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AudienceError`] when the value breaks the normalization rule.
    pub fn parse_single(value: &str) -> Result<Audience, AudienceError> {
        Audience::parse(&[value])
    }

    /// Creates a one-entry [`Audience`] from a validated [`ResourceUri`].
    #[must_use]
    pub fn from_resource(resource: ResourceUri) -> Audience {
        Audience {
            entries: vec![resource.0],
        }
    }

    /// Reports whether the set contains the validated [`ResourceUri`].
    ///
    /// # Security invariant
    ///
    /// Both values use the exact same canonicalization rule, so binary search
    /// checks exact normalized recipient membership without re-parsing.
    #[must_use]
    pub fn contains_resource(&self, resource: &ResourceUri) -> bool {
        self.entries.binary_search(&resource.0).is_ok()
    }

    /// Reports whether the set names a recipient.
    ///
    /// # Security invariant
    ///
    /// The argument is normalized by the same function that construction uses,
    /// so the member test cannot accept a value that the set does not hold. A
    /// malformed argument reports `false`, so a received value that no
    /// recipient could name cannot satisfy a check.
    #[must_use]
    pub fn contains(&self, resource: &str) -> bool {
        match normalize(resource) {
            Ok(normalized) => self.entries.binary_search(&normalized).is_ok(),
            Err(_) => false,
        }
    }

    /// Returns the entries in the canonical order.
    ///
    /// # Security invariant
    ///
    /// The iterator yields each recipient once, in byte order, so a caller that
    /// renders the set cannot produce a second representation of it.
    pub fn entries(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(String::as_str)
    }

    /// Returns the number of distinct recipients.
    ///
    /// # Security invariant
    ///
    /// The count is the number of distinct canonical entries, so a duplicated
    /// value cannot inflate a limit check that reads this value.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Reports whether the set names no recipient.
    ///
    /// # Security invariant
    ///
    /// The constructor refuses an empty set, so this method reports `false` for
    /// every value that a caller can hold. It exists so that a caller can test
    /// for the impossible state without unwrapping.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl fmt::Display for Audience {
    /// Writes the entries in the canonical order, separated by one space.
    ///
    /// # Security invariant
    ///
    /// A space cannot appear in an accepted entry, so the rendering is
    /// unambiguous and a caller that splits it on a space recovers the set.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, entry) in self.entries.iter().enumerate() {
            if index > 0 {
                formatter.write_str(" ")?;
            }
            formatter.write_str(entry)?;
        }
        Ok(())
    }
}

/// Applies the normalization rule to one resource identifier.
fn normalize(value: &str) -> Result<String, AudienceError> {
    if value.is_empty() {
        return Err(AudienceError::Empty);
    }
    if value.len() > MAX_LENGTH {
        return Err(AudienceError::TooLong);
    }
    let parsed = uri::parse(value).map_err(|error| match error {
        UriError::Empty => AudienceError::Empty,
        UriError::ForbiddenByte => AudienceError::ForbiddenCharacter,
        UriError::NotAbsolute => AudienceError::NotAbsolute,
        UriError::UserInfo => AudienceError::UserInfo,
        UriError::EmptyHost => AudienceError::NoHost,
        UriError::MalformedHost => AudienceError::MalformedHost,
        UriError::InvalidPort => AudienceError::Port,
    })?;
    if parsed.fragment.is_some() {
        return Err(AudienceError::Fragment);
    }
    let port = parsed
        .port
        .filter(|&port| !is_default_port(parsed.scheme, port));
    Ok(finish(
        parsed.scheme,
        parsed.host,
        parsed.ipv6,
        port,
        parsed.path_and_query,
    ))
}

/// Assembles the canonical form from the normalized components.
fn finish(
    scheme: &str,
    host: &str,
    ipv6: Option<core::net::Ipv6Addr>,
    port: Option<u16>,
    tail: &str,
) -> String {
    use core::fmt::Write as _;

    let mut normalized = String::with_capacity(scheme.len() + host.len() + tail.len() + 9);
    normalized.push_str(&scheme.to_ascii_lowercase());
    normalized.push_str("://");
    if let Some(ipv6) = ipv6 {
        let _ = write!(normalized, "[{ipv6}]");
    } else {
        normalized.push_str(&host.to_ascii_lowercase());
    }
    if let Some(port) = port {
        let _ = write!(normalized, ":{port}");
    }
    normalized.push_str(tail);
    normalized
}

/// Reports whether a port is the default port of a scheme.
fn is_default_port(scheme: &str, port: u16) -> bool {
    if scheme.eq_ignore_ascii_case("https") {
        port == 443
    } else if scheme.eq_ignore_ascii_case("http") {
        port == 80
    } else {
        false
    }
}

/// The reason that an audience value was refused.
///
/// # Security invariant
///
/// Each variant names a structural property of the received value and carries
/// no text, so a rendering layer cannot disclose a received value through the
/// error.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum AudienceError {
    /// The array holds no value.
    #[error("the audience holds no resource identifier")]
    Empty,
    /// The array holds more than eight values.
    #[error("the audience holds more than eight resource identifiers")]
    TooMany,
    /// One value is longer than five hundred and twelve bytes.
    #[error("a resource identifier is longer than five hundred and twelve bytes")]
    TooLong,
    /// The value is not an absolute URI with a scheme and an authority.
    #[error("the resource identifier is not an absolute URI with an authority")]
    NotAbsolute,
    /// The authority names no host.
    #[error("the resource identifier names no host")]
    NoHost,
    /// The authority names a malformed host, such as an invalid bracketed IPv6 literal.
    #[error("the resource identifier names a malformed host")]
    MalformedHost,
    /// The authority carries a userinfo component.
    #[error("the resource identifier carries a userinfo component")]
    UserInfo,
    /// The port is empty, carries a leading zero, or falls outside `1..=65535`.
    #[error("the resource identifier carries a malformed port")]
    Port,
    /// The value carries a fragment.
    #[error("the resource identifier carries a fragment")]
    Fragment,
    /// The value carries whitespace or an ASCII control byte.
    #[error("the resource identifier carries a forbidden character")]
    ForbiddenCharacter,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn host_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            proptest::sample::select(b"abcdefgh019-.".as_slice()),
            1..=12,
        )
        .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    fn path_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            proptest::sample::select(b"abcdefghXYZ019-._~/".as_slice()),
            0..=12,
        )
        .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    fn resource_strategy() -> impl Strategy<Value = (String, String, u16, String, String)> {
        (
            proptest::sample::select(vec!["https".to_owned(), "http".to_owned()]),
            host_strategy(),
            prop_oneof![Just(443u16), Just(80u16), 1u16..=65535],
            path_strategy(),
            prop_oneof![Just(String::new()), Just("?a=1".to_owned())],
        )
    }

    fn render(scheme: &str, host: &str, port: u16, path: &str, query: &str) -> String {
        format!("{scheme}://{host}:{port}/{path}{query}")
    }

    proptest! {
        // Duplicates, a new order, a mixed case in the case-insensitive
        // components, and a default port all produce one representation.
        #[test]
        fn one_audience_has_one_representation(
            values in proptest::collection::vec(resource_strategy(), 1..=4),
        ) {
            let received: Vec<String> = values
                .iter()
                .map(|(scheme, host, port, path, query)| {
                    render(
                        &scheme.to_ascii_uppercase(),
                        &host.to_ascii_uppercase(),
                        *port,
                        path,
                        query,
                    )
                })
                .collect();
            let received: Vec<&str> = received.iter().map(String::as_str).collect();
            let parsed = Audience::parse(&received).expect("every value is absolute");

            // The same set, written in the canonical form, parses equal.
            let canonical: Vec<String> = values
                .iter()
                .map(|(scheme, host, port, path, query)| {
                    let port = if is_default_port(scheme, *port) { String::new() } else { format!(":{port}") };
                    format!("{scheme}://{host}{port}/{path}{query}")
                })
                .collect();
            let canonical: Vec<&str> = canonical.iter().map(String::as_str).collect();
            let expected = Audience::parse(&canonical).expect("every value is absolute");

            prop_assert_eq!(&parsed, &expected);
            prop_assert_eq!(parsed.to_string(), expected.to_string());
        }

        // Every entry of the set is contained in it, and the rendering round
        // trips through the parser.
        #[test]
        fn every_entry_is_contained(values in proptest::collection::vec(resource_strategy(), 1..=4)) {
            let received: Vec<String> = values
                .iter()
                .map(|(scheme, host, port, path, query)| render(scheme, host, *port, path, query))
                .collect();
            let received: Vec<&str> = received.iter().map(String::as_str).collect();
            let parsed = Audience::parse(&received).expect("every value is absolute");
            for entry in parsed.entries() {
                prop_assert!(parsed.contains(entry));
            }
            let rendered = parsed.to_string();
            let entries: Vec<&str> = rendered.split(' ').collect();
            let reparsed = Audience::parse(&entries).expect("the rendering is absolute");
            prop_assert_eq!(&parsed, &reparsed);
            prop_assert_eq!(rendered, reparsed.to_string());
        }
    }

    #[test]
    fn the_default_port_is_the_absence_of_a_port() {
        let first = Audience::parse(&["https://api.example.test"]).expect("an absolute URI");
        let second = Audience::parse(&["https://API.EXAMPLE.TEST:443"]).expect("an absolute URI");
        assert_eq!(first, second);
        assert_eq!(first.to_string(), "https://api.example.test");
        assert!(first.contains("https://api.example.test:443"));
        assert!(second.contains("https://api.example.test"));
    }

    #[test]
    fn a_non_default_port_participates() {
        let audience =
            Audience::parse(&["https://api.example.test:8443"]).expect("an absolute URI");
        assert!(audience.contains("https://api.example.test:8443"));
        assert!(!audience.contains("https://api.example.test"));
    }

    #[test]
    fn the_path_and_the_query_keep_their_case() {
        let audience =
            Audience::parse(&["https://api.example.test/Read?Q=1"]).expect("an absolute URI");
        assert!(audience.contains("https://api.example.test/Read?Q=1"));
        assert!(!audience.contains("https://api.example.test/read?Q=1"));
        assert!(!audience.contains("https://api.example.test/Read?q=1"));
    }

    #[test]
    fn an_array_of_one_and_a_single_value_have_one_representation() {
        let array = Audience::parse(&["https://api.example.test"]).expect("an absolute URI");
        let single = Audience::parse_single("https://api.example.test").expect("an absolute URI");
        assert_eq!(array, single);
    }

    #[test]
    fn a_duplicate_or_an_order_carries_no_meaning() {
        let first =
            Audience::parse(&["https://a.example", "https://b.example"]).expect("an absolute URI");
        let second = Audience::parse(&[
            "https://b.example",
            "https://a.example",
            "https://a.example:443",
        ])
        .expect("an absolute URI");
        assert_eq!(first, second);
        assert_eq!(first.len(), 2);
        assert!(!first.is_empty());
        assert_eq!(first.to_string(), "https://a.example https://b.example");
    }

    #[test]
    fn a_malformed_value_is_refused() {
        assert_eq!(Audience::parse(&[]), Err(AudienceError::Empty));
        assert_eq!(Audience::parse_single(""), Err(AudienceError::Empty));
        assert_eq!(
            Audience::parse_single("api.example.test"),
            Err(AudienceError::NotAbsolute)
        );
        assert_eq!(
            Audience::parse_single("/api"),
            Err(AudienceError::NotAbsolute)
        );
        assert_eq!(
            Audience::parse_single("https://"),
            Err(AudienceError::NoHost)
        );
        assert_eq!(
            Audience::parse_single("https://user@api.example.test"),
            Err(AudienceError::UserInfo)
        );
        assert_eq!(
            Audience::parse_single("https://api.example.test:port"),
            Err(AudienceError::Port)
        );
        assert_eq!(
            Audience::parse_single("https://api.example.test/cb#fragment"),
            Err(AudienceError::Fragment)
        );
        let long = format!("https://api.example.test/{}", "a".repeat(MAX_LENGTH));
        assert_eq!(Audience::parse_single(&long), Err(AudienceError::TooLong));
        let many: Vec<String> = (0..=MAX_ENTRIES)
            .map(|index| format!("https://api{index}.example.test"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(Audience::parse(&many), Err(AudienceError::TooMany));
    }

    #[test]
    fn an_ipv6_literal_is_normalized() {
        let audience = Audience::parse(&["HTTPS://[::1]:443/cb"]).expect("an absolute URI");
        assert_eq!(audience.to_string(), "https://[::1]/cb");
        assert!(audience.contains("https://[::1]/cb"));

        let expanded = Audience::parse(&["https://[::01]/api"]).expect("expanded IPv6");
        let compact = Audience::parse(&["https://[::1]/api"]).expect("compact IPv6");
        assert_eq!(expanded, compact);
        assert_eq!(expanded.to_string(), "https://[::1]/api");
        assert!(compact.contains("https://[0:0:0:0:0:0:0:1]/api"));

        let full = Audience::parse_single("https://[2001:0DB8:0000:0000::0001]:443/v1")
            .expect("canonicalizes RFC 5952 IPv6");
        assert_eq!(full.to_string(), "https://[2001:db8::1]/v1");
    }

    #[test]
    fn rejects_empty_host_invalid_brackets_bad_ports_and_whitespace() {
        assert_eq!(
            Audience::parse_single("https://:443"),
            Err(AudienceError::NoHost)
        );
        assert_eq!(
            Audience::parse_single("https://:443/cb"),
            Err(AudienceError::NoHost)
        );
        assert_eq!(
            Audience::parse_single("https://[]"),
            Err(AudienceError::MalformedHost)
        );
        assert_eq!(
            Audience::parse_single("https://[127.0.0.1]"),
            Err(AudienceError::MalformedHost)
        );
        for bad_port in [
            "https://api.example.test:0",
            "https://api.example.test:99999",
            "https://api.example.test:0443",
        ] {
            assert_eq!(
                Audience::parse_single(bad_port),
                Err(AudienceError::Port),
                "{bad_port}"
            );
        }
        for with_ws in [
            "https://api.example.test/a b",
            "https://api.example.test/a\r\nb",
            "https://api.example.test/a\nb",
            "https://api.example.test/a\tb",
        ] {
            assert_eq!(
                Audience::parse_single(with_ws),
                Err(AudienceError::ForbiddenCharacter),
                "{with_ws:?}"
            );
        }
    }
}
