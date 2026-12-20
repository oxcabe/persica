//! The ordered name and value pairs of a form-encoded request.
//!
//! RFC 6749 section 4.1.1 states that the client adds the authorization request
//! parameters to the query component in the
//! `application/x-www-form-urlencoded` format that Appendix B defines. This
//! module reads that format and nothing else: it decodes one input into
//! ordered pairs and refuses the whole input when a rule breaks.
//!
//! # Termination
//!
//! The scanner is linear and every iteration advances by at least one byte, so
//! the parser terminates on every input, including an input that no rule
//! admits. This module is a deterministic fuzz target (`cargo xtask fuzz`),
//! and the properties below assert that an arbitrary input either is refused or
//! yields pairs inside the stated bounds.
//!
//! # Security invariant
//!
//! A refused input yields no pair, because the only constructor returns the
//! pairs it read or an error that carries none of them. Every accepted name and
//! value is bounded, carries no control byte, and is valid Unicode, so a caller
//! that hands a pair to a domain parser cannot receive an unbounded value or a
//! value that breaks a header or a record. A repeated name is refused rather
//! than resolved, because RFC 6749 section 3.1 states that a parameter must not
//! be included more than once, and a later duplicate would otherwise decide the
//! request.
//!
//! ```
//! # use carozo::Form;
//! let form = Form::parse("response_type=code&client_id=sample-app&scope=example%3Aread")
//!     .expect("a well-formed form");
//! assert_eq!(form.value("client_id"), Some("sample-app"));
//! assert_eq!(form.value("scope"), Some("example:read"));
//! assert_eq!(form.value("state"), None);
//! ```

use core::fmt;
use std::borrow::Cow;

use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::secret::Secret;

/// The largest number of pairs that one input carries.
///
/// RFC 6749 section 4.1.1 defines five parameters for this request and RFC 7636
/// section 4.3 adds two, so the bound leaves room for the extension parameters
/// that section 3.1 requires the server to ignore without letting a received
/// value grow the stored request without limit.
pub const MAX_PAIRS: usize = 32;

/// The longest accepted parameter name, in bytes.
///
/// Every OAuth 2.1 and OpenID Connect parameter name is shorter than
/// thirty-two bytes, and an unrecognized name is ignored rather than read, so
/// the bound refuses a long name before any parser looks at it.
pub const MAX_NAME_LENGTH: usize = 64;

/// The longest accepted parameter value, in bytes.
///
/// Matches the 16,384-byte token ceiling so form-encoded `ML-DSA`
/// `client_assertion` JWTs, introspected tokens, and `id_token_hint` values
/// pass form decoding while every shorter domain parser (`RedirectUri`,
/// `ClientState`, `CodeVerifier`, and `Nonce`) still enforces its own tight
/// domain bound.
pub const MAX_VALUE_LENGTH: usize = 16_384;

/// Maximum accepted aggregate byte length of one raw form-encoded input.
///
/// Caps total allocation across all [`MAX_PAIRS`] parameters at 64 KiB even
/// when callers invoke [`Form::parse`] outside an HTTP body-size guard.
pub const MAX_FORM_BYTES: usize = 65_536;

/// Maximum number of repeated values accepted for one allowlisted multi-value
/// parameter name (such as RFC 8707 `resource` or RFC 8693 `audience`).
pub const MAX_REPEATED_VALUES: usize = 8;

/// One decoded name and value pair.
///
/// The value borrows from the input when the pair carries no escape and owns a
/// decoded copy otherwise, so the common case allocates nothing. Any owned
/// buffer is erased when the pair drops.
#[derive(Clone, PartialEq, Eq)]
struct Pair<'a> {
    /// The decoded name.
    name: Cow<'a, str>,
    /// The decoded value.
    value: Cow<'a, str>,
}

impl Drop for Pair<'_> {
    fn drop(&mut self) {
        if let Cow::Owned(ref mut owned) = self.name {
            owned.zeroize();
        }
        if let Cow::Owned(ref mut owned) = self.value {
            owned.zeroize();
        }
    }
}

/// The decoded pairs of one form-encoded input, in the order that the input
/// carried them.
///
/// # Security invariant
///
/// The only constructor is [`Form::parse`], and it returns a value only after
/// every pair passed the name bound, the value bound, the pair count, the
/// escape rule, the control-byte rule, and the duplicate-name rule. A caller
/// therefore cannot hold a form that carries an unbounded value or two values
/// for one name. The type implements no [`fmt::Display`], redacts every value
/// in [`fmt::Debug`], and erases owned decoded strings on drop so credentials
/// submitted in a form body cannot leak through formatting or linger in freed
/// heap memory.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Form<'a> {
    pairs: Vec<Pair<'a>>,
}

impl fmt::Debug for Form<'_> {
    /// Writes the decoded field names and redacts every field value.
    ///
    /// # Security invariant
    ///
    /// Field values never appear in the formatted output, so formatting a
    /// parsed form in diagnostics cannot disclose a password, code, or
    /// verifier.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = formatter.debug_list();
        for pair in &self.pairs {
            list.entry(&format_args!("{}=<redacted>", pair.name));
        }
        list.finish()
    }
}

impl<'a> Form<'a> {
    /// Parses a form-encoded input into ordered pairs.
    ///
    /// The input is a query string without the leading `?`, or a request body
    /// without the separator. An empty input is the empty form, because a
    /// request that carries no parameter is well formed and the use case
    /// refuses it for the missing parameter instead.
    ///
    /// # Security invariant
    ///
    /// The scan touches each byte once and refuses the whole input on the first
    /// broken rule, so a hostile input cannot make the parser backtrack, loop,
    /// or allocate beyond the bounds that the constants state. A pair with no
    /// `=` carries an empty value, which [`Form::value`] reports as absent, so
    /// the caller applies the RFC 6749 section 3.1 rule in one place.
    ///
    /// # Error Conditions
    ///
    /// Returns [`WireError`] when the input holds an empty field, more than
    /// [`MAX_PAIRS`] pairs, a name longer than [`MAX_NAME_LENGTH`] bytes, a
    /// value longer than [`MAX_VALUE_LENGTH`] bytes, a repeated name, a percent
    /// escape that is not two hexadecimal digits, a decoded control byte, or a
    /// decoded byte sequence that is not valid Unicode.
    pub fn parse(input: &'a str) -> Result<Form<'a>, WireError> {
        Form::parse_with_multi(input, &[])
    }

    /// Parses a form-encoded input into ordered pairs while permitting repeated
    /// occurrences of the exact parameter names in `multi_keys`.
    ///
    /// Every parameter name absent from `multi_keys` remains strictly
    /// single-valued and fails with [`WireError::DuplicateName`] on repetition.
    /// Each allowlisted name in `multi_keys` accepts at most
    /// [`MAX_REPEATED_VALUES`] non-empty occurrences and rejects empty values
    /// with [`WireError::EmptyMultiValue`].
    ///
    /// # Security invariant
    ///
    /// Performs one bounded linear scan over `input`, enforcing
    /// [`MAX_FORM_BYTES`], [`MAX_PAIRS`], [`MAX_NAME_LENGTH`],
    /// [`MAX_VALUE_LENGTH`], and [`MAX_REPEATED_VALUES`] without backtracking.
    ///
    /// # Error Conditions
    ///
    /// Returns [`WireError`] when the input carries malformed framing, exceeds
    /// any size or count bound, repeats a non-allowlisted parameter name, or
    /// supplies an empty value for an allowlisted multi-value parameter.
    pub fn parse_with_multi(input: &'a str, multi_keys: &[&str]) -> Result<Form<'a>, WireError> {
        let (form, deferred_error) = Form::parse_with_multi_internal(input, multi_keys, false)?;
        if let Some(error) = deferred_error {
            return Err(error);
        }
        Ok(form)
    }

    /// Parses a form-encoded input identically to [`Form::parse_with_multi`],
    /// deferring [`WireError::EmptyMultiValue`] and
    /// [`WireError::TooManyRepeatedValues`] on allowlisted multi-value keys so
    /// authorization-endpoint callers can validate `client_id` and
    /// `redirect_uri` before redirecting with `invalid_target`.
    ///
    /// # Security invariant
    ///
    /// Enforces [`MAX_FORM_BYTES`], [`MAX_PAIRS`] across all fields (including
    /// skipped invalid multi-value entries), [`MAX_NAME_LENGTH`],
    /// [`MAX_VALUE_LENGTH`], UTF-8 and control-byte checks, and
    /// [`WireError::DuplicateName`] on every single-valued parameter before
    /// returning.
    pub(crate) fn parse_with_deferred_multi(
        input: &'a str,
        multi_keys: &[&str],
    ) -> Result<(Form<'a>, Option<WireError>), WireError> {
        Form::parse_with_multi_internal(input, multi_keys, true)
    }

    fn parse_with_multi_internal(
        input: &'a str,
        multi_keys: &[&str],
        defer_multi_errors: bool,
    ) -> Result<(Form<'a>, Option<WireError>), WireError> {
        if input.is_empty() {
            return Ok((Form { pairs: Vec::new() }, None));
        }
        if input.len() > MAX_FORM_BYTES {
            return Err(WireError::ValueTooLong);
        }
        let mut pairs: Vec<Pair<'a>> = Vec::new();
        let mut deferred_error: Option<WireError> = None;
        for (field_count, field) in input.split('&').enumerate() {
            if field.is_empty() {
                return Err(WireError::EmptyField);
            }
            if field_count == MAX_PAIRS {
                return Err(WireError::TooManyPairs);
            }
            let (raw_name, raw_value) = match field.split_once('=') {
                Some((name, value)) => (name, value),
                None => (field, ""),
            };
            let name = decode_form_component(raw_name, MAX_NAME_LENGTH, WireError::NameTooLong)?;
            let value =
                decode_form_component(raw_value, MAX_VALUE_LENGTH, WireError::ValueTooLong)?;
            let is_multi = multi_keys.contains(&name.as_ref());
            if is_multi {
                if value.is_empty() {
                    if defer_multi_errors {
                        deferred_error.get_or_insert(WireError::EmptyMultiValue);
                        continue;
                    }
                    return Err(WireError::EmptyMultiValue);
                }
                let existing = pairs.iter().filter(|pair| pair.name == name).count();
                if existing >= MAX_REPEATED_VALUES {
                    if defer_multi_errors {
                        deferred_error.get_or_insert(WireError::TooManyRepeatedValues);
                        continue;
                    }
                    return Err(WireError::TooManyRepeatedValues);
                }
            } else if pairs.iter().any(|pair| pair.name == name) {
                return Err(WireError::DuplicateName);
            }
            pairs.push(Pair { name, value });
        }
        Ok((Form { pairs }, deferred_error))
    }

    /// Returns the unique value of a parameter, or `None` when the parameter is
    /// absent, carries no value, or appears more than once.
    ///
    /// RFC 6749 section 3.1 states that a parameter that is sent without a
    /// value is treated as if it were omitted, so `client_id=` reports `None`
    /// and the caller refuses the request for the missing parameter rather than
    /// reading an empty identifier.
    ///
    /// # Security invariant
    ///
    /// The lookup compares the decoded name byte for byte and never folds,
    /// trims, or decodes it a second time, so a parameter whose name differs
    /// from the registered spelling identifies nothing. When a name appears
    /// more than once via [`Form::parse_with_multi`], this method returns
    /// `None` instead of silently selecting only the first occurrence; callers
    /// reading multi-value parameters must call [`Form::values`].
    #[must_use]
    pub fn value(&self, name: &str) -> Option<&str> {
        let mut matches = self.pairs.iter().filter(|pair| pair.name == name);
        let first = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        let value = first.value.as_ref();
        (!value.is_empty()).then_some(value)
    }

    /// Returns all non-empty decoded values for `name` in received order.
    ///
    /// # Security invariant
    ///
    /// Compares `name` byte for byte and preserves exact received order across
    /// at most [`MAX_REPEATED_VALUES`] entries for allowlisted multi-value
    /// parameters.
    #[must_use]
    pub fn values(&self, name: &str) -> Vec<&str> {
        self.pairs
            .iter()
            .filter(|pair| pair.name == name && !pair.value.is_empty())
            .map(|pair| pair.value.as_ref())
            .collect()
    }

    /// Removes a parameter value from the form and moves it into a [`Secret`].
    ///
    /// Returns `None` when the parameter is absent or empty, matching
    /// [`Form::value`]. When the value was percent-decoded into an owned
    /// string, this method moves that allocation directly into the returned
    /// [`Secret`] without leaving a second copy inside the form.
    ///
    /// # Security invariant
    ///
    /// After this method returns `Some`, the slot inside this form holds an
    /// empty borrowed slice, so later calls to [`Form::value`] or
    /// [`Form::take_secret`] for the same name return `None` and the secret
    /// lives only inside the zeroizing [`Secret`] wrapper.
    #[must_use]
    pub fn take_secret(&mut self, name: &str) -> Option<Secret<String>> {
        let position = self.pairs.iter().position(|pair| pair.name == name)?;
        if self.pairs[position].value.is_empty() {
            return None;
        }
        let value = core::mem::replace(&mut self.pairs[position].value, Cow::Borrowed(""));
        Some(Secret::new(value.into_owned()))
    }

    /// Returns the decoded pairs in the order that the input carried them.
    ///
    /// # Security invariant
    ///
    /// The iterator yields each pair once and in the received order, so a
    /// reader that records the names can reproduce exactly the checks that the
    /// use case saw. Both members are bounded and contain no control byte.
    pub fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.pairs
            .iter()
            .map(|pair| (pair.name.as_ref(), pair.value.as_ref()))
    }

    /// Returns the number of pairs.
    ///
    /// # Security invariant
    ///
    /// The count is the number of accepted pairs and never the number of fields
    /// in the input, so a refused input reports no count at all.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    /// Reports whether the input carried no pair.
    ///
    /// # Security invariant
    ///
    /// An empty form grants nothing and names no parameter, so a caller that
    /// refuses an incomplete request cannot mistake it for a complete one.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }
}

/// Decodes one `application/x-www-form-urlencoded` component and enforces the
/// length bound, percent-escape syntax, control-byte ban, and UTF-8 validity.
///
/// The bound applies to the encoded length, which is never shorter than the
/// decoded length, so checking it before the scan bounds both work and
/// allocation. Intermediate decoded bytes live inside [`Zeroizing`] so every
/// early error return erases partial secret bytes automatically.
pub(crate) fn decode_form_component<'a>(
    raw: &'a str,
    limit: usize,
    too_long: WireError,
) -> Result<Cow<'a, str>, WireError> {
    if raw.len() > limit {
        return Err(too_long);
    }
    let bytes = raw.as_bytes();
    if !bytes.iter().any(|byte| *byte == b'%' || *byte == b'+') {
        if bytes.iter().any(|byte| is_control(*byte)) {
            return Err(WireError::ControlByte);
        }
        return Ok(Cow::Borrowed(raw));
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                let high = bytes
                    .get(index + 1)
                    .copied()
                    .and_then(hex_value)
                    .ok_or(WireError::Escape)?;
                let low = bytes
                    .get(index + 2)
                    .copied()
                    .and_then(hex_value)
                    .ok_or(WireError::Escape)?;
                decoded.push(high << 4 | low);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    if decoded.iter().any(|byte| is_control(*byte)) {
        return Err(WireError::ControlByte);
    }
    let text = String::from_utf8(core::mem::take(&mut *decoded)).map_err(|error| {
        let _zeroize_on_drop = Zeroizing::new(error.into_bytes());
        WireError::NotUtf8
    })?;
    Ok(Cow::Owned(text))
}

/// Reports whether a byte is a control byte.
///
/// The set is the C0 controls and delete. Every specification that this server
/// reads excludes them from a header, a form field, and a stored record, so a
/// decoded value that carries one is refused before a domain parser sees it.
const fn is_control(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f
}

/// Returns the value of one hexadecimal digit.
///
/// Both cases are accepted, because RFC 3986 section 2.1 admits both and a
/// client chooses the case.
const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// The reason that a form-encoded input was refused.
///
/// # Security invariant
///
/// Each variant names a structural property of the input and carries no text,
/// so a rendering layer cannot disclose a received value through the error and
/// a refusal cannot become a pair.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum WireError {
    /// Two fields are separated by nothing, which a leading, a trailing, or a
    /// repeated separator produces.
    #[error("the form carries an empty field")]
    EmptyField,
    /// The input carries more than thirty-two pairs.
    #[error("the form carries more than thirty-two parameters")]
    TooManyPairs,
    /// One name is longer than sixty-four bytes.
    #[error("a parameter name is longer than sixty-four bytes")]
    NameTooLong,
    /// One value exceeds [`MAX_VALUE_LENGTH`] (16,384 bytes) or the total form
    /// exceeds [`MAX_FORM_BYTES`] (65,536 bytes).
    #[error("a parameter value exceeds the maximum permitted length of 16384 bytes")]
    ValueTooLong,
    /// One name appears more than once.
    #[error("the form repeats a parameter name")]
    DuplicateName,
    /// An allowlisted multi-value parameter appears more than
    /// [`MAX_REPEATED_VALUES`] times.
    #[error("a repeated parameter exceeds the maximum occurrence limit")]
    TooManyRepeatedValues,
    /// An allowlisted multi-value parameter carries an empty value.
    #[error("a multi-value parameter carries an empty value")]
    EmptyMultiValue,
    /// A percent escape is not two hexadecimal digits.
    #[error("a percent escape is not two hexadecimal digits")]
    Escape,
    /// A decoded name or value carries a control byte.
    #[error("a parameter carries a control byte")]
    ControlByte,
    /// A decoded name or value is not valid Unicode.
    #[error("a parameter is not valid Unicode")]
    NotUtf8,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Percent-encodes one component with the conservative alphabet, so the
    /// encoder never emits a byte that the parser has to guess about.
    fn encode_component(output: &mut String, component: &str) {
        for byte in component.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    output.push(char::from(byte));
                }
                _ => {
                    output.push('%');
                    output.push(char::from(b"0123456789ABCDEF"[usize::from(byte >> 4)]));
                    output.push(char::from(b"0123456789ABCDEF"[usize::from(byte & 0x0f)]));
                }
            }
        }
    }

    /// Percent-encodes a list of pairs into one form-encoded input.
    fn encode(pairs: &[(String, String)]) -> String {
        let mut output = String::new();
        for (index, (name, value)) in pairs.iter().enumerate() {
            if index > 0 {
                output.push('&');
            }
            encode_component(&mut output, name);
            output.push('=');
            encode_component(&mut output, value);
        }
        output
    }

    /// The bytes that a generated name or value can carry.
    ///
    /// The set is every printable ASCII byte and two characters outside it, so
    /// the generator reaches the space, the plus, the percent, the separator,
    /// and a multi-byte character. No control byte is generated, because the
    /// parser refuses one by design.
    const ALPHABET: &[u8] = b"aZ09 -._~%&+=:/?#[]@!$'()*,;<>\x22\\^`{|}\xc3\xa9\xe2\x9c\x93";

    fn text_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(proptest::sample::select(ALPHABET), 0..=24)
            .prop_map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    /// A short value, whose percent encoding stays inside the name bound.
    fn short_text_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(proptest::sample::select(ALPHABET), 0..=8)
            .prop_map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    fn pairs_strategy() -> impl Strategy<Value = Vec<(String, String)>> {
        proptest::collection::vec((text_strategy(), text_strategy()), 0..=8).prop_map(|pairs| {
            let mut distinct: Vec<(String, String)> = Vec::new();
            for (index, (_, value)) in pairs.into_iter().enumerate() {
                distinct.push((format!("n{index}"), value));
            }
            distinct
        })
    }

    proptest! {
        // Every pair that the encoder produces parses back to itself, in the
        // received order. The property covers the space, the plus, the percent,
        // the separator, and a two-byte character.
        #[test]
        fn a_valid_input_round_trips(pairs in pairs_strategy()) {
            let encoded = encode(&pairs);
            let form = Form::parse(&encoded).expect("the encoder produces a valid form");
            let read: Vec<(String, String)> = form
                .pairs()
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect();
            prop_assert_eq!(read, pairs);
            prop_assert_eq!(form.len(), form.pairs().count());
        }

        // An arbitrary input either is refused or yields pairs inside the
        // bounds, so the parser stays inside its budget on every input.
        #[test]
        fn an_arbitrary_input_stays_within_the_bounds(input in any::<String>()) {
            if let Ok(form) = Form::parse(&input) {
                prop_assert!(form.len() <= MAX_PAIRS);
                for (name, value) in form.pairs() {
                    prop_assert!(name.len() <= MAX_NAME_LENGTH);
                    prop_assert!(value.len() <= MAX_VALUE_LENGTH);
                    prop_assert!(!name.bytes().any(is_control));
                    prop_assert!(!value.bytes().any(is_control));
                }
            }
        }

        // The same property over arbitrary bytes, which reach the parser as a
        // lossy Unicode string. The parser never panics on either form.
        #[test]
        fn arbitrary_bytes_are_refused_or_bounded(bytes in proptest::collection::vec(any::<u8>(), 0..=64)) {
            let input = String::from_utf8_lossy(&bytes);
            if let Ok(form) = Form::parse(&input) {
                prop_assert!(form.len() <= MAX_PAIRS);
                for (name, value) in form.pairs() {
                    prop_assert!(name.len() <= MAX_NAME_LENGTH);
                    prop_assert!(value.len() <= MAX_VALUE_LENGTH);
                }
            }
        }

        // A refused input yields no pair. The generator corrupts a valid
        // encoding with one rule break, and the parser refuses the whole input:
        // there is no partial form to read.
        #[test]
        fn a_refused_input_yields_no_form(
            pairs in pairs_strategy(),
            name in short_text_strategy(),
            value in short_text_strategy(),
        ) {
            // A duplicate name is the one corruption whose validity depends on
            // the generated name, so the encoder produces the two fields.
            let pair = (name, value);
            let duplicated = encode(&[pair.clone(), pair]);
            prop_assert_eq!(Form::parse(&duplicated), Err(WireError::DuplicateName));

            // A broken escape, a control byte, and an empty field are each
            // refused whatever the rest of the input holds.
            prop_assert_eq!(Form::parse("a=%G1"), Err(WireError::Escape));
            prop_assert_eq!(Form::parse("a=%1"), Err(WireError::Escape));
            prop_assert_eq!(Form::parse("a=1&"), Err(WireError::EmptyField));
            prop_assert_eq!(Form::parse("a=1&&b=2"), Err(WireError::EmptyField));
            prop_assert_eq!(Form::parse("a=one\x07two"), Err(WireError::ControlByte));

            // A valid encoding with one more pair than the bound is refused
            // rather than truncated.
            let mut many: Vec<(String, String)> = pairs;
            while many.len() <= MAX_PAIRS {
                many.push((format!("n{}", many.len()), "v".to_owned()));
            }
            let encoded = encode(&many);
            prop_assert_eq!(Form::parse(&encoded), Err(WireError::TooManyPairs));

            // A valid encoding with an oversized value is refused.
            let long = format!("a={}", "v".repeat(MAX_VALUE_LENGTH + 1));
            prop_assert_eq!(Form::parse(&long), Err(WireError::ValueTooLong));
        }
    }

    #[test]
    fn an_empty_input_is_the_empty_form() {
        let form = Form::parse("").expect("an empty input is well formed");
        assert!(form.is_empty());
        assert_eq!(form.len(), 0);
        assert_eq!(form.value("client_id"), None);
    }

    #[test]
    fn a_parameter_without_a_value_is_reported_as_absent() {
        // RFC 6749 section 3.1 states that a parameter sent without a value is
        // treated as omitted.
        let form = Form::parse("client_id=&state=s").expect("a well-formed form");
        assert_eq!(form.value("client_id"), None);
        assert_eq!(form.value("state"), Some("s"));
        assert_eq!(form.len(), 2, "the pair is still read");
        let pairs: Vec<(&str, &str)> = form.pairs().collect();
        assert_eq!(pairs, vec![("client_id", ""), ("state", "s")]);
    }

    #[test]
    fn a_field_without_a_separator_carries_an_empty_value() {
        let form = Form::parse("scope").expect("a well-formed form");
        assert_eq!(form.value("scope"), None);
        assert_eq!(form.len(), 1);
    }

    #[test]
    fn a_plus_decodes_to_a_space_and_a_percent_escape_decodes_once() {
        let form = Form::parse("a=one+two&b=%2B%25&c=%c3%a9").expect("a well-formed form");
        assert_eq!(form.value("a"), Some("one two"));
        assert_eq!(form.value("b"), Some("+%"));
        assert_eq!(form.value("c"), Some("é"));
        assert_eq!(form.value("A"), None, "the lookup does not fold");
    }

    #[test]
    fn a_percent_escape_that_decodes_to_a_control_byte_is_refused() {
        for input in ["a=%00", "a=%1F", "a=%7f", "a=%0a", "%09=x"] {
            assert_eq!(
                Form::parse(input),
                Err(WireError::ControlByte),
                "{input} carries a control byte"
            );
        }
    }

    #[test]
    fn a_percent_escape_that_is_not_utf8_is_refused() {
        assert_eq!(Form::parse("a=%ff"), Err(WireError::NotUtf8));
        assert_eq!(Form::parse("a=%80%80"), Err(WireError::NotUtf8));
    }

    #[test]
    fn an_overlong_name_is_refused_before_the_value_is_read() {
        let long = format!("{}=1", "n".repeat(MAX_NAME_LENGTH + 1));
        assert_eq!(Form::parse(&long), Err(WireError::NameTooLong));
    }

    #[test]
    fn the_pairs_keep_the_received_order() {
        let form = Form::parse("b=2&a=1&c=3").expect("a well-formed form");
        let names: Vec<&str> = form.pairs().map(|(name, _)| name).collect();
        assert_eq!(names, vec!["b", "a", "c"]);
    }

    #[test]
    fn debug_redacts_values_and_take_secret_moves_credentials() {
        let mut form =
            Form::parse("username=demo&password=s3cr%21et&empty=").expect("a well-formed form");
        let debug = format!("{form:?}");
        assert!(debug.contains("username=<redacted>"));
        assert!(debug.contains("password=<redacted>"));
        assert!(!debug.contains("demo"));
        assert!(!debug.contains("s3cr!et"));

        let secret = form.take_secret("password").expect("present secret");
        assert_eq!(secret.expose(), "s3cr!et");
        assert_eq!(form.value("password"), None);
        assert!(form.take_secret("password").is_none());
        assert!(form.take_secret("empty").is_none());
        assert!(form.take_secret("missing").is_none());
    }

    #[test]
    fn a_large_input_is_refused_without_reading_past_the_bound() {
        // A value longer than the bound is refused at the bound, so the work is
        // bounded by the constant and not by the input length.
        let input = format!("a={}", "v".repeat(1 << 20));
        assert_eq!(Form::parse(&input), Err(WireError::ValueTooLong));
    }

    #[test]
    fn parse_with_multi_enforces_allowlist_bounds_and_safe_value_lookup() {
        let form = Form::parse_with_multi(
            "client_id=app&resource=https%3A%2F%2Fa.example&resource=https%3A%2F%2Fb.example",
            &["resource"],
        )
        .expect("allowlisted multi-value form parses");
        assert_eq!(form.value("client_id"), Some("app"));
        assert_eq!(
            form.value("resource"),
            None,
            "value() must not silently return only the first of repeated values"
        );
        assert_eq!(
            form.values("resource"),
            vec!["https://a.example", "https://b.example"]
        );

        let single = Form::parse_with_multi("resource=https%3A%2F%2Fa.example", &["resource"])
            .expect("single value on multi key parses");
        assert_eq!(single.value("resource"), Some("https://a.example"));
        assert_eq!(single.values("resource"), vec!["https://a.example"]);

        assert_eq!(
            Form::parse_with_multi("client_id=a&client_id=b", &["resource"]),
            Err(WireError::DuplicateName)
        );
        assert_eq!(
            Form::parse_with_multi("resource=", &["resource"]),
            Err(WireError::EmptyMultiValue)
        );
        assert_eq!(
            Form::parse_with_multi("resource", &["resource"]),
            Err(WireError::EmptyMultiValue)
        );
        let nine: String = (0..=MAX_REPEATED_VALUES)
            .map(|i| format!("resource=https://r{i}.example"))
            .collect::<Vec<_>>()
            .join("&");
        assert_eq!(
            Form::parse_with_multi(&nine, &["resource"]),
            Err(WireError::TooManyRepeatedValues)
        );
    }
}
