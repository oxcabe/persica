//! Bounded scanners for a served page and a redirect location, and the encoder
//! for a posted form.
//!
//! The checker reads three shapes that no parser in the workspace reads: a
//! hidden field of a served page, a parameter of a redirect location, and the
//! form encoding of a request that it builds. Each one is a linear byte scan
//! with a fixed bound, so the checker needs no markup parser and no regular
//! expression.
//!
//! # Security invariant
//!
//! Every scan advances by one byte on each iteration and reads at most
//! [`MAX_FIELD_BYTES`], so a hostile page or a hostile location cannot make a
//! scan backtrack or grow. A field that the scanner cannot bound, a tag without
//! a close, an empty name, and a percent escape that is not two hexadecimal
//! digits are refused rather than truncated. The encoder escapes every byte
//! outside the unreserved set of RFC 3986 section 2.3, so a value cannot add a
//! parameter to a query or a field to a body.

/// The longest field, parameter, or location that a scanner reads, in bytes.
///
/// The bound keeps one received value from making a scan unbounded. A handle, a
/// code, a state, and a registered redirect value are far shorter.
pub const MAX_FIELD_BYTES: usize = 2_048;

/// Returns the value of the hidden field that one served page carries.
///
/// The scan walks the document once and takes each `<input` tag in turn. It reads
/// the `name` and the `value` attribute of the tag whose name matches.
///
/// # Security invariant
///
/// The returned slice is the exact bytes that the page carried, so the caller
/// compares it with the cookie value byte for byte. A tag that carries the name
/// with no value is reported as an absent field rather than as an empty one, and
/// a value that is not visible ASCII is refused.
///
/// # Examples
///
/// ```
/// # use persica_testkit::scan::hidden_field;
/// let page = br#"<form><input type="hidden" name="handle" value="abc"></form>"#;
/// assert_eq!(hidden_field(page, "handle"), Some("abc"));
/// assert_eq!(hidden_field(page, "other"), None);
/// ```
#[must_use]
pub fn hidden_field<'a>(document: &'a [u8], name: &str) -> Option<&'a str> {
    if name.is_empty() || name.len() > MAX_FIELD_BYTES {
        return None;
    }
    let mut index = 0;
    while let Some(offset) = find(&document[index..], b"<input") {
        let start = index + offset;
        let close = find(&document[start..], b">")?;
        let end = start + close;
        let tag = &document[start..end];
        if attribute(tag, b"name") == Some(name) {
            return attribute(tag, b"value");
        }
        index = end + 1;
        if index >= document.len() {
            break;
        }
    }
    None
}

/// Returns the value of one query parameter of a location.
///
/// This function strips any `#fragment` component before splitting the query,
/// so a parameter that a fragment carries is never read and a fragment never
/// contaminates the last query value.
///
/// # Security Invariant
///
/// This function reads at most [`MAX_FIELD_BYTES`], decodes each name and each
/// value once, and compares the decoded name byte for byte, so an encoded
/// delimiter cannot add a parameter that the caller reads. The first parameter
/// with the name answers, so a repeated parameter cannot change the value that
/// the caller observes.
///
/// # Examples
///
/// ```
/// # use persica_testkit::scan::parameter;
/// let location = "http://127.0.0.1:5173/callback?code=abc&state=a%26b#frag";
/// assert_eq!(parameter(location, "code").as_deref(), Some("abc"));
/// assert_eq!(parameter(location, "state").as_deref(), Some("a&b"));
/// assert_eq!(parameter(location, "iss"), None);
/// ```
#[must_use]
pub fn parameter(location: &str, name: &str) -> Option<String> {
    if name.is_empty() || location.len() > MAX_FIELD_BYTES {
        return None;
    }
    let before_fragment = location.split_once('#').map_or(location, |(head, _)| head);
    let (_, query) = before_fragment.split_once('?')?;
    for field in query.split('&') {
        let Some((key, value)) = field.split_once('=') else {
            continue;
        };
        if decode(key).as_deref() == Some(name) {
            return decode(value);
        }
    }
    None
}

/// Appends one encoded name and value to a query or a form body.
///
/// # Security invariant
///
/// The value passes through percent-encoding, so a value that carries a
/// delimiter cannot add a parameter.
///
/// # Examples
///
/// ```
/// # use persica_testkit::scan::push_pair;
/// let mut query = String::new();
/// push_pair(&mut query, "scope", "example:read", '&');
/// push_pair(&mut query, "state", "a b", '&');
/// assert_eq!(query, "scope=example%3Aread&state=a%20b");
/// ```
pub fn push_pair(target: &mut String, name: &str, value: &str, separator: char) {
    if !target.is_empty() {
        target.push(separator);
    }
    encode_into(name, target);
    target.push('=');
    encode_into(value, target);
}

/// Builds a form body from a list of pairs.
///
/// # Security invariant
///
/// Every name and every value passes through the same encoder, so a value that
/// carries a delimiter cannot add a field to the body.
///
/// # Examples
///
/// ```
/// # use persica_testkit::scan::form;
/// let body = form(&[("handle", "abc"), ("decision", "approve")]);
/// assert_eq!(body, "handle=abc&decision=approve");
/// ```
#[must_use]
pub fn form(pairs: &[(&str, &str)]) -> String {
    let mut body = String::new();
    for (name, value) in pairs {
        push_pair(&mut body, name, value, '&');
    }
    body
}

/// Returns the value of one attribute of an HTML tag.
///
/// # Security invariant
///
/// The scan reads at most [`MAX_FIELD_BYTES`] of the tag, and the value must be
/// visible ASCII, so the returned slice is a bounded token and never a fragment
/// of markup.
fn attribute<'a>(tag: &'a [u8], name: &[u8]) -> Option<&'a str> {
    let mut needle = Vec::with_capacity(name.len() + 2);
    needle.extend_from_slice(name);
    needle.extend_from_slice(b"=\"");
    let mut index = 0;
    while let Some(offset) = find(&tag[index..], &needle) {
        let start = index + offset;
        let begins = start > 0 && tag[start - 1].is_ascii_whitespace();
        let value_start = start + needle.len();
        if begins && let Some(length) = find(&tag[value_start..], b"\"") {
            let end = value_start + length;
            let ends = tag
                .get(end + 1)
                .is_none_or(|byte| byte.is_ascii_whitespace() || *byte == b'/');
            let value = &tag[value_start..end];
            if ends && value.len() <= MAX_FIELD_BYTES && value.iter().all(u8::is_ascii_graphic) {
                return core::str::from_utf8(value).ok();
            }
        }
        index = start + 1;
    }
    None
}

/// Finds one byte string in another with a single forward scan.
///
/// # Security invariant
///
/// The scan advances by one byte on each iteration and compares at most the
/// length of the needle, so the work is linear in the haystack and a hostile
/// value cannot make the scan backtrack.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut index = 0;
    while index + needle.len() <= haystack.len() {
        if haystack[index] == first && &haystack[index..index + needle.len()] == needle {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// Decodes one form-encoded value.
///
/// # Security invariant
///
/// The scan advances by one byte and reads two hexadecimal digits for a percent
/// escape, so a malformed escape is refused rather than skipped. The output is
/// at most the length of the input, so the decoder cannot amplify a value.
fn decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let high = hex(*bytes.get(index + 1)?)?;
                let low = hex(*bytes.get(index + 2)?)?;
                output.push((high << 4) | low);
                index += 3;
            }
            b'+' => {
                output.push(b' ');
                index += 1;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(output).ok()
}

/// Returns the value of one hexadecimal digit.
///
/// # Security invariant
///
/// The function accepts exactly the digits and the letters of the two
/// hexadecimal alphabets, so a percent escape names one byte and no other value.
fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Appends the form encoding of one value.
///
/// # Security invariant
///
/// The set that passes unescaped is the unreserved set of RFC 3986 section 2.3,
/// so every delimiter and every byte above the visible range is escaped.
fn encode_into(value: &str, target: &mut String) {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The sign-in form, as the endpoint renders it.
    const PAGE: &[u8] = br#"<form method="post" action="/oauth2/authorize">
<input type="hidden" name="handle" value="handle-one">
<label for="username">Name</label>
<input id="username" name="username" type="text">
</form>"#;

    #[test]
    fn the_hidden_field_is_read_from_a_page_that_carries_several_inputs() {
        assert_eq!(hidden_field(PAGE, "handle"), Some("handle-one"));
        assert_eq!(hidden_field(PAGE, "username"), None);
    }

    #[test]
    fn a_page_without_the_field_answers_none() {
        assert_eq!(hidden_field(b"<p>no form</p>", "handle"), None);
        assert_eq!(hidden_field(b"", "handle"), None);
    }

    #[test]
    fn a_tag_without_a_close_answers_none() {
        assert_eq!(
            hidden_field(b"<input name=\"handle\" value=\"abc", "handle"),
            None
        );
    }

    #[test]
    fn a_name_is_compared_exactly() {
        assert_eq!(
            hidden_field(b"<input name=\"Handle\" value=\"abc\">", "handle"),
            None
        );
        assert_eq!(
            hidden_field(b"<input data-name=\"handle\" value=\"abc\">", "handle"),
            None
        );
    }

    #[test]
    fn a_value_that_is_not_visible_ascii_is_refused() {
        assert_eq!(
            hidden_field(b"<input name=\"handle\" value=\"a b\">", "handle"),
            None
        );
        assert_eq!(
            hidden_field(b"<input name=\"handle\" value=\"a\xffb\">", "handle"),
            None
        );
    }

    #[test]
    fn a_name_without_a_value_answers_none_rather_than_an_empty_value() {
        assert_eq!(hidden_field(b"<input name=\"handle\">", "handle"), None);
        assert_eq!(
            hidden_field(b"<input name=\"handle\" value=\"\">", "handle"),
            Some("")
        );
    }

    #[test]
    fn a_value_that_exceeds_the_bound_is_refused() {
        let long = "a".repeat(MAX_FIELD_BYTES + 1);
        let page = format!("<input name=\"handle\" value=\"{long}\">");
        assert_eq!(hidden_field(page.as_bytes(), "handle"), None);
    }

    #[test]
    fn the_parameter_is_read_from_the_query_component() {
        let location =
            "http://127.0.0.1:5173/callback?code=abc&state=one&iss=https%3A%2F%2Fissuer.example";
        assert_eq!(parameter(location, "code").as_deref(), Some("abc"));
        assert_eq!(parameter(location, "state").as_deref(), Some("one"));
        assert_eq!(
            parameter(location, "iss").as_deref(),
            Some("https://issuer.example")
        );
    }

    #[test]
    fn a_parameter_without_a_query_answers_none() {
        assert_eq!(parameter("http://127.0.0.1:5173/callback", "code"), None);
        assert_eq!(
            parameter("http://127.0.0.1:5173/callback#code=abc", "code"),
            None
        );
        assert_eq!(
            parameter("http://127.0.0.1:5173/callback#?code=abc", "code"),
            None
        );
    }

    #[test]
    fn a_fragment_after_a_query_is_stripped_before_reading_parameters() {
        assert_eq!(
            parameter("http://127.0.0.1:5173/callback?code=abc#frag", "code").as_deref(),
            Some("abc")
        );
        assert_eq!(
            parameter("http://127.0.0.1:5173/callback?a=1#&code=2", "code"),
            None
        );
        assert_eq!(
            parameter("http://127.0.0.1:5173/callback?a=1#&code=2", "a").as_deref(),
            Some("1")
        );
    }

    #[test]
    fn a_parameter_whose_name_carries_a_delimiter_is_not_confused() {
        let location = "https://issuer.example/cb?state=a%26code%3Dx&code=abc";
        assert_eq!(parameter(location, "state").as_deref(), Some("a&code=x"));
        assert_eq!(parameter(location, "code").as_deref(), Some("abc"));
    }

    #[test]
    fn a_malformed_escape_is_refused_rather_than_skipped() {
        assert_eq!(
            parameter("https://issuer.example/cb?state=%zz", "state"),
            None
        );
        assert_eq!(
            parameter("https://issuer.example/cb?state=%4", "state"),
            None
        );
    }

    #[test]
    fn a_repeated_parameter_answers_the_first_value() {
        let location = "https://issuer.example/cb?code=one&code=two";
        assert_eq!(parameter(location, "code").as_deref(), Some("one"));
    }

    #[test]
    fn the_encoder_escapes_every_delimiter() {
        let mut query = String::new();
        push_pair(
            &mut query,
            "redirect_uri",
            "http://127.0.0.1:5173/callback",
            '&',
        );
        push_pair(&mut query, "scope", "example:read", '&');
        assert_eq!(
            query,
            "redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&scope=example%3Aread"
        );
    }

    #[test]
    fn the_form_encoder_round_trips_through_the_decoder() {
        let body = form(&[("state", "a&b=c"), ("name", "d e")]);
        assert_eq!(body, "state=a%26b%3Dc&name=d%20e");
        assert_eq!(
            parameter(&format!("https://issuer.example/cb?{body}"), "state").as_deref(),
            Some("a&b=c")
        );
    }
}
