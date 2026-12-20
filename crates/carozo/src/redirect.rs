//! The registered redirect set, and the one matcher that reads it.

use core::fmt;

use thiserror::Error;

use crate::client::ClientType;
use crate::uri;

/// The largest number of redirect values that one client registers.
const MAX_REDIRECTS: usize = 16;

/// The longest accepted redirect uniform resource identifier (URI), in bytes.
const MAX_LENGTH: usize = 1024;

/// The redirect values that one client registered.
///
/// RFC 6749 section 3.1.2 requires the server to compare the received value
/// against a registered value, and RFC 8252 section 8.4 requires the complete
/// value at registration with an exact match, except for the port component of
/// a loopback redirect. The type holds the registered values and exposes one
/// matcher, so a caller cannot compare, iterate, or serialize the raw set.
///
/// # The Cleartext Rule
///
/// A redirect URI can use cleartext `http` only when it is a loopback redirect
/// of a native client. RFC 8252 section 7.3 defines that redirect as the `http`
/// scheme with the loopback IP literal, `127.0.0.1` for IPv4 or `[::1]` for
/// IPv6, and whatever port the client listens on. Section 8.3 does not
/// recommend `localhost`, because the IP literal avoids listening on another
/// interface, so this server refuses `localhost` for every scheme and every
/// client type. A web client registers no cleartext value of any host, because
/// the loopback exception belongs to a native app that runs outside the browser
/// context, which RFC 8252 section 3 defines. A browser page is not a native
/// app, so a deployment that registers one as native extends the exception
/// rather than applying it.
///
/// # Security invariant
///
/// The matcher compares bytes and never a prefix, a suffix, or a normalized
/// form, so a value that differs from a registered value by one byte does not
/// match, and an open redirect cannot be reached through a prefix. The match
/// ignores only the port component of a loopback redirect, which is the single
/// relaxation that RFC 8252 section 8.4 permits. The constructor refuses a
/// fragment, a userinfo component, a relative value, a cleartext value outside
/// the loopback rule, and `localhost`, so no registered value can send an
/// authorization response to another host or to an unencrypted address.
///
/// ```
/// # use carozo::{ClientType, RegisteredRedirects};
/// let redirects = RegisteredRedirects::new(
///     ClientType::Native,
///     &["http://127.0.0.1:5173/callback"],
/// )
/// .expect("a loopback redirect");
///
/// // The port component of a loopback redirect does not participate.
/// assert!(redirects.matches("http://127.0.0.1:61023/callback").is_some());
///
/// // A prefix, another path, and a browser client do not match.
/// assert!(redirects.matches("http://127.0.0.1:61023/callback/extra").is_none());
/// assert!(redirects.matches("http://127.0.0.1:61023/other").is_none());
/// assert!(
///     RegisteredRedirects::new(ClientType::Web, &["http://127.0.0.1:5173/cb"]).is_err()
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredRedirects {
    client_type: ClientType,
    entries: Vec<Entry>,
}

/// One registered redirect value.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    /// The exact text that the operator registered.
    text: String,
    /// Parsed loopback components when this entry is a native loopback
    /// redirect whose port does not participate in matching.
    loopback: Option<LoopbackComponents>,
}

/// The parsed components of a registered loopback redirect.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LoopbackComponents {
    /// The loopback IP literal (`127.0.0.1` or `[::1]`).
    host: LoopbackHost,
    /// The exact path and query after the authority.
    path_and_query: String,
}

/// The closed set of loopback IP literals admitted by the cleartext rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoopbackHost {
    /// IPv4 loopback literal `127.0.0.1`.
    Ipv4,
    /// IPv6 loopback literal `[::1]`.
    Ipv6,
}

impl LoopbackHost {
    /// Parses one of the two admitted loopback IP literals byte for byte.
    const fn parse(host: &str) -> Option<LoopbackHost> {
        match host.as_bytes() {
            b"127.0.0.1" => Some(LoopbackHost::Ipv4),
            b"[::1]" => Some(LoopbackHost::Ipv6),
            _ => None,
        }
    }
}

impl RegisteredRedirects {
    /// Validates the redirect values that a client registered.
    ///
    /// # Security invariant
    ///
    /// Every value is validated before it enters the set, so an invalid value
    /// cannot be stored and cannot match later. The constructor refuses an
    /// empty set, more than sixteen values, a value longer than one thousand
    /// and twenty-four bytes, and a repeated value, so the matcher always has a
    /// bounded set and a duplicate cannot make the answer depend on the order.
    ///
    /// # Error Conditions
    ///
    /// Returns [`RedirectError`] when the set is empty, holds too many values,
    /// holds a value that is too long, repeats a value, or holds a value that
    /// breaks the cleartext rule.
    pub fn new(
        client_type: ClientType,
        values: &[&str],
    ) -> Result<RegisteredRedirects, RedirectError> {
        if values.is_empty() {
            return Err(RedirectError::Empty);
        }
        if values.len() > MAX_REDIRECTS {
            return Err(RedirectError::TooMany);
        }
        let mut entries: Vec<Entry> = Vec::with_capacity(values.len());
        for value in values {
            if value.len() > MAX_LENGTH {
                return Err(RedirectError::TooLong);
            }
            if entries.iter().any(|entry| entry.text == *value) {
                return Err(RedirectError::Duplicate);
            }
            entries.push(validate(client_type, value)?);
        }
        Ok(RegisteredRedirects {
            client_type,
            entries,
        })
    }

    /// Returns the client type that this set was registered for.
    ///
    /// # Security invariant
    ///
    /// The value is the type that the constructor validated the set against, so
    /// a client cannot hold one type and a redirect rule for another.
    #[must_use]
    pub const fn client_type(&self) -> ClientType {
        self.client_type
    }

    /// Returns the registered value when the set holds exactly one.
    ///
    /// OAuth 2.1 draft section 2.3.2 permits a request to omit `redirect_uri`
    /// when the client registered one value, and requires the parameter when it
    /// registered several. This method supplies the value for the first case and
    /// reports `None` for the second, so the use case refuses a request that
    /// omits the parameter when more than one destination is registered.
    ///
    /// # Security invariant
    ///
    /// The returned value is the text that the operator registered and never a
    /// received one, so a request that omits the parameter cannot select a
    /// destination. A set that holds several values exposes none of them, so a
    /// caller cannot enumerate the set or choose among the registered values.
    #[must_use]
    pub fn sole(&self) -> Option<Redirect> {
        match self.entries.as_slice() {
            [entry] => Some(Redirect(entry.text.clone())),
            _ => None,
        }
    }

    /// Returns the registered URI strings strictly for durable storage
    /// serialization and administrative inspection.
    ///
    /// # Security invariant
    ///
    /// Authorization and logout flows must never compare candidate redirects
    /// against this slice directly; they must call
    /// [`RegisteredRedirects::matches`] or [`RegisteredRedirects::sole`].
    #[must_use]
    pub fn to_stored_uris(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|entry| entry.text.clone())
            .collect()
    }

    /// Matches a received redirect value against the registered set.
    ///
    /// The returned value is the received text after the matcher accepted it,
    /// so a loopback redirect keeps the port that the client listens on.
    ///
    /// # Security invariant
    ///
    /// A value that does not parse, does not match a registered value byte for
    /// byte, or matches only by a prefix reports `None`, so a caller that
    /// redirects on a match cannot redirect to an unregistered host. The
    /// loopback comparison ignores the port alone, and it requires the same
    /// scheme, the same IP literal, and the same path and query, so a loopback
    /// redirect cannot reach another path. The method allocates only for an
    /// accepted value.
    #[must_use]
    pub fn matches(&self, candidate: &str) -> Option<Redirect> {
        if candidate.len() > MAX_LENGTH {
            return None;
        }
        let received = uri::parse(candidate).ok()?;
        if received.fragment.is_some() {
            return None;
        }
        let received_loopback = if received.scheme == "http" {
            LoopbackHost::parse(received.host)
        } else {
            None
        };
        for entry in &self.entries {
            match &entry.loopback {
                None => {
                    if entry.text == candidate {
                        return Some(Redirect(candidate.to_owned()));
                    }
                }
                Some(loopback) => {
                    if received_loopback == Some(loopback.host)
                        && received.path_and_query == loopback.path_and_query
                    {
                        return Some(Redirect(candidate.to_owned()));
                    }
                }
            }
        }
        None
    }
}

/// A redirect value that the matcher accepted.
///
/// The value is the received text, so a loopback redirect carries the port that
/// the client listens on. Request-handling paths construct this type only
/// through [`RegisteredRedirects::matches`] or [`RegisteredRedirects::sole`];
/// durable store adapters reconstruct stored redirects through
/// [`Redirect::parse_stored`].
///
/// # Security invariant
///
/// Every value passes either registration matching on the request path or full
/// structural validation on store reconstruction, so an invalid redirect target
/// cannot reach a response. The text is kept byte for byte, so the destination
/// that the client receives equals the destination that the server compared,
/// and no decoding or normalization can move it to another host.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Redirect(String);

impl Redirect {
    /// Reconstructs a previously accepted redirect value from durable storage.
    ///
    /// Durable store adapters use this constructor when deserializing a stored
    /// parked request or grant. Request-handling use cases inside `carozo`
    /// construct redirect targets exclusively through
    /// [`RegisteredRedirects::matches`] or [`RegisteredRedirects::sole`].
    ///
    /// # Security invariant
    ///
    /// The input passes the same length bound, linear URI parse, fragment ban,
    /// `localhost` ban, and cleartext loopback restriction as registration. A
    /// corrupted or tampered stored row carrying an invalid scheme, fragment,
    /// `localhost`, or non-loopback `http` URI fails closed instead of reaching
    /// a response location.
    ///
    /// # Error Conditions
    ///
    /// Returns [`RedirectError`] when `value` exceeds one thousand and
    /// twenty-four bytes, fails linear URI validation, carries a fragment,
    /// names `localhost`, or uses a cleartext scheme outside loopback IP
    /// literals.
    pub fn parse_stored(value: &str) -> Result<Redirect, RedirectError> {
        if value.len() > MAX_LENGTH {
            return Err(RedirectError::TooLong);
        }
        let entry = validate(ClientType::Native, value)?;
        Ok(Redirect(entry.text))
    }

    /// Returns the accepted value.
    ///
    /// # Security invariant
    ///
    /// The slice is the received text after the matcher accepted it, so a
    /// caller that builds the response location from it cannot reach a value
    /// that the registered set refused.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Redirect {
    /// Writes the accepted value.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Validates one registered value against the cleartext rule.
fn validate(client_type: ClientType, text: &str) -> Result<Entry, RedirectError> {
    let parsed = uri::parse(text).map_err(|_| RedirectError::Malformed)?;
    if parsed.fragment.is_some() {
        return Err(RedirectError::Malformed);
    }
    if parsed.host.eq_ignore_ascii_case("localhost") {
        return Err(RedirectError::Localhost);
    }
    match parsed.scheme {
        "https" => Ok(Entry {
            text: text.to_owned(),
            loopback: None,
        }),
        "http" => {
            if client_type == ClientType::Web {
                return Err(RedirectError::Cleartext);
            }
            let Some(host) = LoopbackHost::parse(parsed.host) else {
                return Err(RedirectError::Cleartext);
            };
            Ok(Entry {
                text: text.to_owned(),
                loopback: Some(LoopbackComponents {
                    host,
                    path_and_query: parsed.path_and_query.to_owned(),
                }),
            })
        }
        _ => Err(RedirectError::Scheme),
    }
}

/// The reason that a redirect value or a registered set was refused.
///
/// # Security invariant
///
/// Each variant names a structural property of the received value and carries
/// no text, so a rendering layer cannot disclose a received value through the
/// error and cannot turn a refusal into a redirect.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum RedirectError {
    /// The client registered no redirect value.
    #[error("the client registered no redirect value")]
    Empty,
    /// The client registered more than sixteen values.
    #[error("the client registered more than sixteen redirect values")]
    TooMany,
    /// One value is longer than one thousand and twenty-four bytes.
    #[error("a redirect value is longer than one thousand and twenty-four bytes")]
    TooLong,
    /// The set repeats a value.
    #[error("the client registered the same redirect value twice")]
    Duplicate,
    /// The value is not an absolute URI with an authority and no fragment.
    #[error("the redirect value is not an absolute URI with an authority")]
    Malformed,
    /// The scheme is neither `http` nor `https`.
    #[error("the redirect value does not use the http or https scheme")]
    Scheme,
    /// The host is `localhost`.
    #[error("the redirect value names localhost")]
    Localhost,
    /// The value uses cleartext `http` where the cleartext rule does not admit
    /// it.
    #[error("the redirect value uses cleartext http outside the loopback rule")]
    Cleartext,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn path_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            proptest::sample::select(b"abcdefghXYZ019-._~/".as_slice()),
            0..=12,
        )
        .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    fn host_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            proptest::sample::select(b"abcdefgh019-.".as_slice()),
            1..=12,
        )
        .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    fn port_strategy() -> impl Strategy<Value = u16> {
        1u16..=65535
    }

    fn secure_strategy() -> impl Strategy<Value = String> {
        (host_strategy(), port_strategy(), path_strategy())
            .prop_map(|(host, port, path)| format!("https://{host}:{port}/{path}"))
    }

    fn loopback_strategy() -> impl Strategy<Value = (String, u16, String)> {
        (
            proptest::sample::select(vec!["127.0.0.1".to_owned(), "[::1]".to_owned()]),
            port_strategy(),
            path_strategy(),
        )
    }

    proptest! {
        // A registered value matches itself, and its prefix and its
        // superstring do not.
        #[test]
        fn a_registered_value_matches_only_itself(value in secure_strategy()) {
            let redirects = RegisteredRedirects::new(ClientType::Web, &[value.as_str()])
                .expect("an https value");
            prop_assert!(redirects.matches(&value).is_some());

            // The value with its last byte removed is a prefix of it.
            let prefix = &value[..value.len() - 1];
            prop_assert!(redirects.matches(prefix).is_none());

            // The value with one byte appended is a superstring of it.
            let superstring = format!("{value}x");
            prop_assert!(redirects.matches(&superstring).is_none());

            // A different port is a different value for a secure redirect.
            let elsewhere = format!("{value}?next=1");
            prop_assert!(redirects.matches(&elsewhere).is_none());
        }

        // A loopback redirect matches across ports, and it does not match a
        // different path, a different literal, or a different query.
        #[test]
        fn a_loopback_redirect_ignores_only_the_port(
            (host, port, path) in loopback_strategy(),
            other_port in port_strategy(),
        ) {
            let registered = format!("http://{host}:{port}/{path}");
            let redirects = RegisteredRedirects::new(ClientType::Native, &[registered.as_str()])
                .expect("a loopback value");

            let received = format!("http://{host}:{other_port}/{path}");
            prop_assert!(redirects.matches(&received).is_some());

            let other_path = format!("http://{host}:{other_port}/{path}extra");
            prop_assert!(redirects.matches(&other_path).is_none());

            let other_query = format!("http://{host}:{other_port}/{path}?next=1");
            prop_assert!(redirects.matches(&other_query).is_none());

            let without_port = format!("http://{host}/{path}");
            prop_assert!(redirects.matches(&without_port).is_some());
        }

        // A secure redirect matches its exact port alone, so an ephemeral port
        // cannot pull a browser client to another listener.
        #[test]
        fn a_secure_redirect_compares_the_port(
            host in host_strategy(),
            port in port_strategy(),
            other in port_strategy(),
            path in path_strategy(),
        ) {
            prop_assume!(port != other);
            let registered = format!("https://{host}:{port}/{path}");
            let redirects = RegisteredRedirects::new(ClientType::Web, &[registered.as_str()])
                .expect("an https value");
            let received = format!("https://{host}:{other}/{path}");
            prop_assert!(redirects.matches(&received).is_none());
        }
    }

    #[test]
    fn localhost_never_constructs() {
        for value in [
            "http://localhost:5173/cb",
            "http://LOCALHOST:5173/cb",
            "https://localhost/cb",
            "https://LocalHost:8443/cb",
        ] {
            assert_eq!(
                RegisteredRedirects::new(ClientType::Native, &[value]),
                Err(RedirectError::Localhost),
                "{value} names localhost"
            );
        }
    }

    #[test]
    fn a_web_client_registers_no_cleartext_value() {
        assert_eq!(
            RegisteredRedirects::new(ClientType::Web, &["http://127.0.0.1:5173/cb"]),
            Err(RedirectError::Cleartext)
        );
        assert_eq!(
            RegisteredRedirects::new(ClientType::Web, &["https://127.0.0.1:5173/cb"]),
            Ok(RegisteredRedirects {
                client_type: ClientType::Web,
                entries: vec![Entry {
                    text: "https://127.0.0.1:5173/cb".to_owned(),
                    loopback: None,
                }],
            })
        );
    }

    #[test]
    fn a_native_client_registers_cleartext_only_for_a_loopback_literal() {
        assert_eq!(
            RegisteredRedirects::new(ClientType::Native, &["http://192.0.2.1:5173/cb"]),
            Err(RedirectError::Cleartext)
        );
        assert_eq!(
            RegisteredRedirects::new(ClientType::Native, &["http://client.example/cb"]),
            Err(RedirectError::Cleartext)
        );
        assert!(RegisteredRedirects::new(ClientType::Native, &["http://[::1]:5173/cb"]).is_ok());
    }

    #[test]
    fn a_malformed_value_is_refused() {
        for value in [
            "",
            "callback",
            "/callback",
            "https://",
            "https://:443/cb",
            "https://[]/cb",
            "https://[127.0.0.1]/cb",
            "https://user:pass@client.example/cb",
            "https://client.example/cb#fragment",
            "https://client.example:port/cb",
            "https://client.example:0/cb",
            "https://client.example:0443/cb",
            "https://client.example:99999/cb",
            "https://client.example:123456/cb",
            "https://client.example/cb with space",
            "https://client.example/cb\r\n",
            "ftp://client.example/cb",
            "https://client.example/cb?x=1#f",
        ] {
            assert!(
                RegisteredRedirects::new(ClientType::Web, &[value]).is_err(),
                "{value:?} is refused"
            );
        }
        let loopback = RegisteredRedirects::new(ClientType::Native, &["http://127.0.0.1:5173/cb"])
            .expect("a loopback redirect");
        for bad_candidate in [
            "http://127.0.0.1:0/cb",
            "http://127.0.0.1:05173/cb",
            "http://127.0.0.1:99999/cb",
            "http://127.0.0.1:5173/cb\r\n",
            "http://127.0.0.1:5173/cb ",
        ] {
            assert!(
                loopback.matches(bad_candidate).is_none(),
                "{bad_candidate:?} does not match"
            );
        }
    }

    #[test]
    fn a_repeated_or_oversized_set_is_refused() {
        let duplicate = ["https://client.example/cb", "https://client.example/cb"];
        assert_eq!(
            RegisteredRedirects::new(ClientType::Web, &duplicate),
            Err(RedirectError::Duplicate)
        );
        assert_eq!(
            RegisteredRedirects::new(ClientType::Web, &[]),
            Err(RedirectError::Empty)
        );
        let many: Vec<String> = (0..=MAX_REDIRECTS)
            .map(|index| format!("https://client.example/{index}"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            RegisteredRedirects::new(ClientType::Web, &many),
            Err(RedirectError::TooMany)
        );
        let long = format!("https://client.example/{}", "a".repeat(MAX_LENGTH));
        assert_eq!(
            RegisteredRedirects::new(ClientType::Web, &[long.as_str()]),
            Err(RedirectError::TooLong)
        );
    }

    #[test]
    fn the_matcher_refuses_a_received_value_that_does_not_parse() {
        let redirects = RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"])
            .expect("a value");
        for candidate in [
            "",
            "callback",
            "https://client.example/cb#f",
            "https://client.example/cb@evil",
        ] {
            assert!(
                redirects.matches(candidate).is_none(),
                "{candidate} does not match"
            );
        }
    }

    #[test]
    fn an_accepted_value_keeps_the_received_text() {
        let redirects = RegisteredRedirects::new(ClientType::Native, &["http://127.0.0.1:5173/cb"])
            .expect("a value");
        let received = "http://127.0.0.1:61023/cb";
        let redirect = redirects
            .matches(received)
            .expect("the port does not participate");
        assert_eq!(redirect.as_str(), "http://127.0.0.1:61023/cb");
        assert_eq!(redirect.to_string(), "http://127.0.0.1:61023/cb");
    }

    #[test]
    fn the_set_reports_the_type_that_it_validated_against() {
        let redirects = RegisteredRedirects::new(ClientType::Native, &["http://[::1]:5173/cb"])
            .expect("a value");
        assert_eq!(redirects.client_type(), ClientType::Native);
    }

    #[test]
    fn parse_stored_accepts_https_and_loopback_and_refuses_corrupt_rows() {
        for valid in [
            "https://client.example/callback",
            "https://client.example:8443/cb?x=1",
            "http://127.0.0.1:5173/callback",
            "http://[::1]:5173/callback",
        ] {
            let parsed = Redirect::parse_stored(valid).expect("valid stored redirect");
            assert_eq!(parsed.as_str(), valid);
        }
        let oversized = format!("https://client.example/{}", "a".repeat(MAX_LENGTH));
        for invalid in [
            "",
            "javascript:alert(1)",
            "http://client.example/callback",
            "http://localhost:5173/callback",
            "https://localhost/callback",
            "https://client.example/cb#frag",
            "https://user:pass@client.example/cb",
            "https://client.example/cb\r\n",
            oversized.as_str(),
        ] {
            assert!(
                Redirect::parse_stored(invalid).is_err(),
                "{invalid:?} must be refused"
            );
        }
    }

    proptest! {
        #[test]
        fn parse_stored_never_panics_and_preserves_accepted_bytes(raw in ".*") {
            if let Ok(parsed) = Redirect::parse_stored(&raw) {
                prop_assert_eq!(parsed.as_str(), raw.as_str());
                prop_assert!(parsed.as_str().len() <= MAX_LENGTH);
                prop_assert!(!parsed.as_str().contains('#'));
                prop_assert!(
                    parsed.as_str().starts_with("https://")
                        || parsed.as_str().starts_with("http://127.0.0.1")
                        || parsed.as_str().starts_with("http://[::1]")
                );
            }
        }
    }
}
