//! The four cookies that interactive browser endpoints read and write.
//!
//! The correlator cookie binds a parked authorization request to the browser
//! that parked it, the session cookie carries the identifier that sign-in
//! minted, the logout cookie protects logout confirmation forms, and the CSRF
//! cookie protects authenticated account-security forms. Every cookie carries
//! a server-minted value and never a value that a request supplied.
//!
//! # Security invariant
//!
//! The parser is a linear byte scan over a bounded header budget. It refuses a
//! single `Cookie` header longer than [`MAX_HEADER_BYTES`], combined `Cookie`
//! headers longer than [`MAX_TOTAL_HEADER_BYTES`], more than [`MAX_COOKIES`]
//! cookies, a repeated target cookie name, a target cookie value longer than
//! [`MAX_VALUE_BYTES`], and a header that is not visible ASCII. Unrelated
//! cookies on the same host or parent domain whose values exceed
//! [`MAX_VALUE_BYTES`] are skipped rather than breaking lookup of this
//! server's cookies. A cookie is set with `Secure`, `HttpOnly`,
//! `SameSite=Lax`, and `Path=/`, and the `__Host-` prefix forbids a domain and
//! requires the other three attributes, so a browser cannot send the value to
//! another origin and a script cannot read it.

use http::HeaderMap;
use http::header::COOKIE;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

/// The name of the cookie that binds a parked request to its browser.
pub const CORRELATOR_COOKIE: &str = "__Host-persica-correlator";

/// The name of the cookie that carries the session identifier.
pub const SESSION_COOKIE: &str = "__Host-persica-session";

/// The name of the stateless double-submit cookie protecting logout
/// confirmation forms.
pub const LOGOUT_COOKIE: &str = "__Host-persica-logout";

/// The name of the stateless double-submit CSRF cookie protecting
/// authenticated account security forms such as TOTP enrollment.
pub const CSRF_COOKIE: &str = "__Host-persica-csrf";

/// The longest single `Cookie` header that the parser reads, in bytes.
pub const MAX_HEADER_BYTES: usize = 4096;

/// The largest combined byte budget across all `Cookie` headers on one request.
pub const MAX_TOTAL_HEADER_BYTES: usize = 16_384;

/// The largest number of cookies that one request can carry.
pub const MAX_COOKIES: usize = 64;

/// The longest target cookie name that the parser accepts, in bytes.
pub const MAX_NAME_BYTES: usize = 64;

/// The longest target cookie value that the parser accepts, in bytes.
///
/// A parked handle is twenty-two bytes and a session identifier is twenty-two,
/// so this bound is far above either value while still refusing a padded
/// target cookie.
pub const MAX_VALUE_BYTES: usize = 256;

/// Reports whether two values are equal in constant time when their lengths
/// agree.
///
/// # Security invariant
///
/// Delegates byte comparison to [`subtle::ConstantTimeEq`] so the compiler
/// cannot short-circuit on the first differing byte. Values of different
/// lengths return `false`, which the caller treats as a refusal.
#[must_use]
pub fn same(first: &str, second: &str) -> bool {
    bool::from(first.as_bytes().ct_eq(second.as_bytes()))
}

/// Returns the value of one cookie, or `None` when the request does not carry a
/// usable one.
///
/// # Security invariant
///
/// The scan touches each byte once and every iteration advances, so a hostile
/// header cannot make the parser backtrack or loop. A single header above
/// [`MAX_HEADER_BYTES`], combined `Cookie` headers above
/// [`MAX_TOTAL_HEADER_BYTES`], more than [`MAX_COOKIES`] entries, a repeated
/// target name, a target value above [`MAX_VALUE_BYTES`], and a header that is
/// not visible ASCII all report `None`. Unrelated cookies whose name or value
/// exceeds [`MAX_NAME_BYTES`] or [`MAX_VALUE_BYTES`] are skipped so large
/// host or parent-domain cookies do not break authentication flows.
#[must_use]
pub fn value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return None;
    }
    let mut found: Option<&str> = None;
    let mut seen = 0usize;
    let mut total_bytes = 0usize;
    for header in headers.get_all(COOKIE) {
        let Ok(header) = header.to_str() else {
            return None;
        };
        if header.len() > MAX_HEADER_BYTES {
            return None;
        }
        total_bytes = total_bytes.saturating_add(header.len());
        if total_bytes > MAX_TOTAL_HEADER_BYTES {
            return None;
        }
        for field in header.split(';') {
            let field = field.trim_matches(|byte: char| byte == ' ' || byte == '\t');
            if field.is_empty() {
                continue;
            }
            seen += 1;
            if seen > MAX_COOKIES {
                return None;
            }
            let (field_name, field_value) = field.split_once('=')?;
            if field_name == name {
                if field_value.is_empty() || field_value.len() > MAX_VALUE_BYTES || found.is_some()
                {
                    return None;
                }
                found = Some(field_value);
            } else if field_name.len() > MAX_NAME_BYTES || field_value.len() > MAX_VALUE_BYTES {
                continue;
            }
        }
    }
    found
}

/// Returns the `Set-Cookie` value that parks a correlator.
///
/// # Security invariant
///
/// The value is a server-minted handle of the bounded alphabet, so it needs no
/// escaping and cannot break the attribute list. The attributes make the cookie
/// a host-only, secure, script-inaccessible value that the browser sends on a
/// top-level navigation, which is the shape that the `__Host-` prefix requires.
#[must_use]
pub fn correlator_cookie(handle: &str) -> String {
    format!("{CORRELATOR_COOKIE}={handle}; Secure; HttpOnly; SameSite=Lax; Path=/")
}

/// Returns the `Set-Cookie` value that starts a session.
///
/// # Security invariant
///
/// The value is a server-minted session identifier wrapped in [`Zeroizing`] so
/// the intermediate header buffer erases on drop. The cookie carries no
/// `Max-Age`, so the browser discards it when the browsing session ends. That
/// bound is shorter than the expiry that the session record holds, so the cookie
/// can never outlive the session that the store admits, and the adapter does not
/// restate the lifetime that the core chose. The attributes are the ones that
/// [`correlator_cookie`] states.
#[must_use]
pub fn session_cookie(session: &str) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "{SESSION_COOKIE}={session}; Secure; HttpOnly; SameSite=Lax; Path=/"
    ))
}

/// Returns the `Set-Cookie` value that binds a logout confirmation form to its
/// browser.
///
/// # Security invariant
///
/// Uses the `__Host-` prefix with `Secure`, `HttpOnly`, `SameSite=Lax`, and
/// `Path=/` so cross-site pages cannot read or forge the confirmation token.
#[must_use]
pub fn logout_cookie(token: &str) -> String {
    format!("{LOGOUT_COOKIE}={token}; Secure; HttpOnly; SameSite=Lax; Path=/")
}

/// Returns the `Set-Cookie` value that clears the browser session cookie.
///
/// # Security invariant
///
/// Matches the `__Host-` prefix and attributes of [`session_cookie`] with
/// `Max-Age=0` so user agents discard the cookie immediately on sign-out.
#[must_use]
pub const fn clear_session_cookie() -> &'static str {
    "__Host-persica-session=; Max-Age=0; Secure; HttpOnly; SameSite=Lax; Path=/"
}

/// Returns the `Set-Cookie` value that clears the logout confirmation cookie.
///
/// # Security invariant
///
/// Matches the `__Host-` prefix and attributes of [`logout_cookie`] with
/// `Max-Age=0` so user agents discard the single-use confirmation token.
#[must_use]
pub const fn clear_logout_cookie() -> &'static str {
    "__Host-persica-logout=; Max-Age=0; Secure; HttpOnly; SameSite=Lax; Path=/"
}

/// Returns the `Set-Cookie` value that binds a double-submit CSRF token to
/// authenticated interactive forms.
///
/// # Security invariant
///
/// Uses the `__Host-` prefix with `Secure`, `HttpOnly`, `SameSite=Lax`, and
/// `Path=/` so cross-site pages cannot read or forge the CSRF token.
#[must_use]
pub fn csrf_cookie(token: &str) -> String {
    format!("{CSRF_COOKIE}={token}; Secure; HttpOnly; SameSite=Lax; Path=/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    /// Builds a header map that carries one cookie header.
    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            COOKIE,
            HeaderValue::from_str(value).expect("a visible value"),
        );
        headers
    }

    #[test]
    fn the_named_cookie_is_read_from_a_header_that_carries_several() {
        let headers = headers("other=1; __Host-persica-correlator=handle; another=2");
        assert_eq!(value(&headers, CORRELATOR_COOKIE), Some("handle"));
        assert_eq!(value(&headers, SESSION_COOKIE), None);
    }

    #[test]
    fn a_repeated_name_is_refused_rather_than_resolved() {
        let headers = headers("__Host-persica-correlator=one; __Host-persica-correlator=two");
        assert_eq!(value(&headers, CORRELATOR_COOKIE), None);
    }

    #[test]
    fn a_field_without_a_separator_is_refused() {
        let headers = headers("__Host-persica-correlator");
        assert_eq!(value(&headers, CORRELATOR_COOKIE), None);
    }

    #[test]
    fn an_empty_value_is_refused() {
        let headers = headers("__Host-persica-correlator=");
        assert_eq!(value(&headers, CORRELATOR_COOKIE), None);
    }

    #[test]
    fn a_header_above_the_bound_is_refused() {
        let long = "a".repeat(MAX_HEADER_BYTES + 1);
        let headers = headers(&format!("other={long}"));
        assert_eq!(value(&headers, CORRELATOR_COOKIE), None);
    }

    #[test]
    fn combined_cookie_headers_above_the_total_budget_are_refused() {
        let mut headers = HeaderMap::new();
        let padding = "x".repeat(3500);
        for index in 0..5 {
            headers.append(
                COOKIE,
                HeaderValue::from_str(&format!("other{index}={padding}")).expect("a visible value"),
            );
        }
        headers.append(
            COOKIE,
            HeaderValue::from_str(&format!("{CORRELATOR_COOKIE}=handle")).expect("a visible value"),
        );
        assert_eq!(value(&headers, CORRELATOR_COOKIE), None);
    }

    #[test]
    fn a_value_above_the_bound_is_refused() {
        let long = "a".repeat(MAX_VALUE_BYTES + 1);
        let headers = headers(&format!("{CORRELATOR_COOKIE}={long}"));
        assert_eq!(value(&headers, CORRELATOR_COOKIE), None);
    }

    #[test]
    fn an_unrelated_cookie_above_the_value_bound_does_not_block_lookup() {
        let large_unrelated = "a".repeat(400);
        let headers = headers(&format!(
            "analytics={large_unrelated}; {CORRELATOR_COOKIE}=handle"
        ));
        assert_eq!(value(&headers, CORRELATOR_COOKIE), Some("handle"));
    }

    #[test]
    fn a_name_is_compared_exactly() {
        let headers = headers("__host-persica-correlator=handle");
        assert_eq!(value(&headers, CORRELATOR_COOKIE), None);
    }

    #[test]
    fn the_comparison_reads_a_value_of_another_length_as_a_difference() {
        assert!(same("handle", "handle"));
        assert!(!same("handle", "handlE"));
        assert!(!same("handle", "handlee"));
        assert!(!same("", "a"));
    }

    #[test]
    fn the_set_cookie_value_carries_every_required_attribute() {
        let cookie = correlator_cookie("handle");
        for attribute in [
            "__Host-persica-correlator=handle",
            "Secure",
            "HttpOnly",
            "SameSite=Lax",
            "Path=/",
        ] {
            assert!(cookie.contains(attribute), "{cookie}");
        }
        assert!(!cookie.contains("Domain"), "{cookie}");
    }

    #[test]
    fn a_session_cookie_ends_with_the_browsing_session() {
        let cookie = session_cookie("value");
        let text = cookie.as_str();
        assert!(text.contains("__Host-persica-session=value"), "{text}");
        assert!(!text.contains("Max-Age"), "{text}");
        for attribute in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
            assert!(text.contains(attribute), "{text}");
        }
    }
}
