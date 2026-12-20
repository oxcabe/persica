//! The parsed scope set, and the single serialization that it has.

use core::fmt;
use std::collections::BTreeSet;

use thiserror::Error;

/// The largest number of scope tokens that one value holds.
const MAX_TOKENS: usize = 32;

/// The largest number of distinct scope tokens that a deployment-wide
/// [`DiscoveryScopes`] union holds.
pub const MAX_DISCOVERY_TOKENS: usize = 1_024;

/// The longest accepted scope token, in bytes.
const MAX_TOKEN_LENGTH: usize = 128;

/// A parsed set of permissions that a client requests or receives.
///
/// RFC 6749 section 3.3 defines the value as one or more space-delimited
/// tokens, states that their order carries no meaning, and states that each
/// token adds an access range. A scope therefore has one canonical form: the
/// distinct tokens in byte order, separated by one space.
///
/// # The Case Rule
///
/// The RFC calls the tokens case-sensitive, and the same section leaves the
/// token vocabulary to the authorization server. This server defines its
/// vocabulary in the lower case and folds the ASCII upper case on input, so
/// `Example:Read`, `example:read`, and `EXAMPLE:READ` are one value. The fold is
/// total over the accepted alphabet and idempotent, so a registered scope
/// cannot be shadowed by a case variant of itself, and no second representation
/// of one set can exist. A token that carries a byte outside the accepted
/// alphabet is refused rather than folded.
///
/// # The Accepted Alphabet
///
/// The accepted alphabet is the exact RFC 6749 section 3.3 `scope-token`
/// grammar (`%x21 / %x23-5B / %x5D-7E`), excluding only space (`0x20`), double
/// quote (`0x22`), and backslash (`0x5C`). HTML output encoding belongs
/// strictly to the HTML rendering adapter rather than to
/// domain token parsing.
///
/// # Security invariant
///
/// Duplicate, reordered, and mixed-case input produce one representation,
/// because construction sorts, removes duplicates, and folds case. A caller
/// that compares two `Scope` values therefore compares two sets, and a
/// duplicated or reordered grant cannot widen an access range. The type has no
/// `From<String>` and no public field, so a value that this type did not
/// canonicalize cannot enter the domain.
///
/// ```
/// # use carozo::Scope;
/// let first = Scope::parse("Example:Read example:write").unwrap();
/// let second = Scope::parse("example:write  example:read").ok();
/// assert!(second.is_none(), "a repeated space is a malformed value");
/// let third = Scope::parse("EXAMPLE:WRITE example:read").unwrap();
/// assert_eq!(first.to_string(), third.to_string());
/// assert_eq!(first.to_string(), "example:read example:write");
/// ```
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Scope {
    tokens: Vec<String>,
}

impl Scope {
    /// Creates the empty scope set.
    ///
    /// The empty set is a real value, because a client can hold a grant with no
    /// access range. A request that omits the scope parameter does not produce
    /// it, because RFC 6749 section 3.3 requires the server to apply a default
    /// or to refuse the request.
    ///
    /// # Security invariant
    ///
    /// The value holds no token, so it grants no access range. A check that
    /// tests membership against the empty set fails for every token, so an
    /// omitted scope cannot fall through to a wider grant.
    #[must_use]
    pub const fn empty() -> Scope {
        Scope { tokens: Vec::new() }
    }

    /// Parses a space-delimited scope value.
    ///
    /// # Security invariant
    ///
    /// The scan is linear in the input length and touches each byte once, so a
    /// hostile value cannot cause backtracking. The token count and the token
    /// length are bounded, so a received value cannot grow the stored set
    /// without limit. Every accepted token is folded to the lower case and the
    /// result is sorted and deduplicated, so two inputs that denote one set
    /// produce one value.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ScopeError`] when the value is empty, carries an empty token,
    /// carries more than thirty-two tokens, carries a token longer than one
    /// hundred and twenty-eight bytes, or carries a byte outside the accepted
    /// protocol subset.
    pub fn parse(value: &str) -> Result<Scope, ScopeError> {
        if value.is_empty() {
            return Err(ScopeError::Empty);
        }
        let mut tokens: Vec<String> = Vec::new();
        for raw in value.split(' ') {
            if tokens.len() == MAX_TOKENS {
                return Err(ScopeError::TooManyTokens);
            }
            tokens.push(fold_token(raw)?);
        }
        tokens.sort_unstable();
        tokens.dedup();
        Ok(Scope { tokens })
    }

    /// Parses an optional space-delimited scope value, returning
    /// [`Scope::empty`] when `value` is empty.
    ///
    /// Durable storage adapters and RFC 9396 flows use this parser when a grant
    /// carries `authorization_details` without coarse-grained `scope` tokens.
    ///
    /// # Security invariant
    ///
    /// Delegates non-empty strings to [`Scope::parse`], so malformed,
    /// overlong, or whitespace-only values still fail closed.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ScopeError`] when `value` is non-empty and fails any rule of
    /// [`Scope::parse`].
    pub fn parse_optional(value: &str) -> Result<Scope, ScopeError> {
        if value.is_empty() {
            Ok(Scope::empty())
        } else {
            Scope::parse(value)
        }
    }

    /// Reports whether the set holds a token.
    ///
    /// # Security invariant
    ///
    /// The argument is folded and validated by the same rule as
    /// [`Scope::parse`], so `contains` and `parse` cannot disagree about which
    /// token a value denotes. A malformed argument reports `false`, so a check
    /// that names a token outside the alphabet cannot widen a grant.
    #[must_use]
    pub fn contains(&self, token: &str) -> bool {
        let Ok(folded) = fold_token(token) else {
            return false;
        };
        self.tokens.binary_search(&folded).is_ok()
    }

    /// Returns the tokens in the canonical order.
    ///
    /// # Security invariant
    ///
    /// The iterator yields each token once, in byte order, so a caller that
    /// renders the set cannot produce a second representation of it.
    pub fn tokens(&self) -> impl Iterator<Item = &str> {
        self.tokens.iter().map(String::as_str)
    }

    /// Returns the number of distinct tokens.
    ///
    /// # Security invariant
    ///
    /// The count is the number of distinct canonical tokens, so a duplicated
    /// input cannot inflate a limit check that reads this value.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// Reports whether the set holds no token.
    ///
    /// # Security invariant
    ///
    /// A value that holds no token reports `true`, so a caller that refuses an
    /// empty set cannot mistake it for a grant.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Reports whether every token in `self` is also present in `other`.
    ///
    /// # Security invariant
    ///
    /// Both scopes hold sorted canonical tokens, so subset evaluation is exact
    /// set inclusion and a refresh request cannot widen a grant through case
    /// variants or duplicate tokens.
    #[must_use]
    pub fn is_subset_of(&self, other: &Scope) -> bool {
        self.tokens
            .iter()
            .all(|token| other.tokens.binary_search(token).is_ok())
    }

    /// Returns the canonical intersection of `self` and `other`.
    ///
    /// # Security invariant
    ///
    /// Preserves canonical sort order and uniqueness while guaranteeing that
    /// every token in the returned set belongs to both `self` and `other`.
    #[must_use]
    pub fn intersection(&self, other: &Scope) -> Scope {
        let tokens = self
            .tokens
            .iter()
            .filter(|token| other.tokens.binary_search(token).is_ok())
            .cloned()
            .collect();
        Scope { tokens }
    }

    /// Returns a copy of this scope set with `token` removed if present.
    ///
    /// # Security invariant
    ///
    /// Applies the same case-folding validation as [`Scope::contains`] so
    /// removing `"openid"` removes every case variant unambiguously.
    #[must_use]
    pub fn without(&self, token: &str) -> Scope {
        let Ok(folded) = fold_token(token) else {
            return self.clone();
        };
        let tokens = self
            .tokens
            .iter()
            .filter(|candidate| candidate.as_str() != folded.as_str())
            .cloned()
            .collect();
        Scope { tokens }
    }
}

impl fmt::Display for Scope {
    /// Writes the canonical form: the distinct tokens in byte order, separated
    /// by one space.
    ///
    /// # Security invariant
    ///
    /// The written text is the one representation of the set, so a downstream
    /// consumer that parses it again obtains an equal value.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, token) in self.tokens.iter().enumerate() {
            if index > 0 {
                formatter.write_str(" ")?;
            }
            formatter.write_str(token)?;
        }
        Ok(())
    }
}

/// Validates one scope token and folds ASCII uppercase bytes to lowercase.
fn fold_token(raw: &str) -> Result<String, ScopeError> {
    if raw.is_empty() {
        return Err(ScopeError::EmptyToken);
    }
    if raw.len() > MAX_TOKEN_LENGTH {
        return Err(ScopeError::TokenTooLong);
    }
    let mut token = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        let folded = byte.to_ascii_lowercase();
        if !is_token_byte(folded) {
            return Err(ScopeError::ForbiddenCharacter);
        }
        token.push(char::from(folded));
    }
    Ok(token)
}

/// Reports whether a folded byte belongs to the RFC 6749 section 3.3 scope
/// token alphabet (`%x21 / %x23-5B / %x5D-7E`).
///
/// The double quote, the backslash, and the space are outside it, and
/// uppercase letters are absent because the caller folds them first.
const fn is_token_byte(byte: u8) -> bool {
    byte == b'!' || (byte >= b'#' && byte <= b'[') || (byte >= b']' && byte <= b'~')
}

/// The reason that a scope value was refused.
///
/// # Security invariant
///
/// Each variant names a structural property of the received text and carries no
/// text, so a rendering layer cannot disclose a received value through the
/// error.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ScopeError {
    /// The value is empty.
    #[error("the scope value is empty")]
    Empty,
    /// The value carries an empty token, which a leading, a trailing, or a
    /// repeated space produces.
    #[error("the scope value carries an empty token")]
    EmptyToken,
    /// The value carries more than thirty-two tokens.
    #[error("the scope value carries more than thirty-two tokens")]
    TooManyTokens,
    /// One token is longer than one hundred and twenty-eight bytes.
    #[error("a scope token is longer than one hundred and twenty-eight bytes")]
    TokenTooLong,
    /// The value carries a byte outside the RFC 6749 scope token alphabet.
    #[error("the scope value carries a character outside the accepted alphabet")]
    ForbiddenCharacter,
}

/// The deployment-wide union of scope tokens published in discovery metadata.
///
/// A single client registration or protocol request holds at most thirty-two
/// tokens in [`Scope`], whereas a deployment with many registered clients can
/// advertise up to [`MAX_DISCOVERY_TOKENS`] distinct scope tokens across its
/// configuration. Construction builds directly from already-validated [`Scope`]
/// values without string concatenation or reparsing.
///
/// # Security invariant
///
/// Every token comes from a validated [`Scope`], is stored in canonical sorted
/// byte order with duplicates removed, and is bounded by
/// [`MAX_DISCOVERY_TOKENS`]. Unvalidated strings cannot enter this set, and an
/// oversized client catalog returns [`DiscoveryScopesError::TooManyTokens`]
/// without panicking.
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq)]
pub struct DiscoveryScopes {
    tokens: Vec<String>,
}

impl DiscoveryScopes {
    /// Creates an empty deployment discovery scope set.
    ///
    /// # Security invariant
    ///
    /// An empty set causes discovery serialization to omit `scopes_supported`
    /// rather than publishing an empty array.
    #[must_use]
    pub const fn empty() -> DiscoveryScopes {
        DiscoveryScopes { tokens: Vec::new() }
    }

    /// Creates a discovery scope set containing the tokens of one validated
    /// [`Scope`].
    ///
    /// # Security invariant
    ///
    /// Preserves the canonical sorted order and deduplication of `scope`
    /// without reparsing. Because [`Scope`] holds at most thirty-two tokens,
    /// this conversion never exceeds [`MAX_DISCOVERY_TOKENS`].
    #[must_use]
    pub fn from_scope(scope: &Scope) -> DiscoveryScopes {
        DiscoveryScopes {
            tokens: scope.tokens.clone(),
        }
    }

    /// Builds a deployment discovery scope set from the union of validated
    /// [`Scope`] values.
    ///
    /// # Security invariant
    ///
    /// Copies canonical tokens directly from each [`Scope`] without string
    /// joining or reparsing, deduplicates tokens in byte order, and stops
    /// immediately with [`DiscoveryScopesError::TooManyTokens`] if adding a
    /// distinct token would exceed [`MAX_DISCOVERY_TOKENS`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`DiscoveryScopesError::TooManyTokens`] when the union contains
    /// more than [`MAX_DISCOVERY_TOKENS`] distinct tokens.
    pub fn from_scopes<'a>(
        scopes: impl IntoIterator<Item = &'a Scope>,
    ) -> Result<DiscoveryScopes, DiscoveryScopesError> {
        let mut distinct: BTreeSet<&'a str> = BTreeSet::new();
        for scope in scopes {
            for token in scope.tokens() {
                if !distinct.contains(token) {
                    if distinct.len() == MAX_DISCOVERY_TOKENS {
                        return Err(DiscoveryScopesError::TooManyTokens);
                    }
                    distinct.insert(token);
                }
            }
        }
        Ok(DiscoveryScopes {
            tokens: distinct.into_iter().map(str::to_owned).collect(),
        })
    }

    /// Returns the distinct scope tokens in canonical byte order.
    ///
    /// # Security invariant
    ///
    /// Each token appears once in canonical byte order, so discovery
    /// serialization is deterministic across client registration orders.
    pub fn tokens(&self) -> impl Iterator<Item = &str> {
        self.tokens.iter().map(String::as_str)
    }

    /// Reports whether the deployment discovery scope set holds no token.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Returns the number of distinct scope tokens in this deployment union.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tokens.len()
    }
}

impl fmt::Display for DiscoveryScopes {
    /// Writes the distinct tokens in canonical byte order separated by one
    /// space.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, token) in self.tokens.iter().enumerate() {
            if index > 0 {
                formatter.write_str(" ")?;
            }
            formatter.write_str(token)?;
        }
        Ok(())
    }
}

/// The reason that a deployment discovery scope union was refused.
///
/// # Security invariant
///
/// Carries no token text so error rendering cannot disclose configuration
/// values.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum DiscoveryScopesError {
    /// The union contains more than [`MAX_DISCOVERY_TOKENS`] distinct tokens.
    #[error("the discovery scope set carries more than one thousand and twenty-four tokens")]
    TooManyTokens,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The bytes that a scope token can carry, including uppercase bytes that
    /// the parser folds and the four HTML punctuation bytes admitted by
    /// RFC 6749 section 3.3 (`&`, `'`, `<`, and `>`).
    const ALPHABET: &[u8] = b"abcxyz019:.-_~/!@#$%&'()*+,;<=>?[]^`{|}ABCXYZ";

    fn token_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(proptest::sample::select(ALPHABET), 1..=12)
            .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    fn token_set_strategy() -> impl Strategy<Value = Vec<String>> {
        proptest::collection::vec(token_strategy(), 1..=8)
    }

    fn fold(token: &str) -> String {
        token
            .bytes()
            .map(|byte| char::from(byte.to_ascii_lowercase()))
            .collect()
    }

    fn canonical(tokens: &[String]) -> String {
        let mut distinct: Vec<String> = tokens.iter().map(|token| fold(token)).collect();
        distinct.sort_unstable();
        distinct.dedup();
        distinct.join(" ")
    }

    proptest! {
        // Duplicates, a new order, and a mixed case all produce the one
        // canonical serialization of the set.
        #[test]
        fn duplicates_order_and_case_have_one_representation(
            tokens in token_set_strategy(),
            order in proptest::collection::vec(any::<u8>(), 1..=8),
            repeats in 1usize..=3,
        ) {
            let mut value = tokens
                .iter()
                .map(|token| fold(token).to_ascii_uppercase())
                .collect::<Vec<String>>();
            for _ in 1..repeats {
                value.extend(tokens.iter().map(|token| fold(token)));
            }
            value.sort_by_key(|token| {
                let sum: u32 = token.bytes().map(u32::from).sum();
                sum + u32::from(order[sum as usize % order.len()])
            });
            let input = value.join(" ");
            let parsed = Scope::parse(&input).expect("the tokens are in the alphabet");
            prop_assert_eq!(parsed.to_string(), canonical(&tokens));
            let rendered = parsed.to_string();
            let reparsed = Scope::parse(&rendered).expect("the canonical form parses");
            prop_assert_eq!(&reparsed, &parsed);
            prop_assert_eq!(reparsed.to_string(), rendered);
        }

        // Every accepted token is a member of the set that the value renders.
        #[test]
        fn a_member_is_contained_in_the_canonical_form(tokens in token_set_strategy()) {
            let parsed = Scope::parse(&tokens.join(" ")).expect("the tokens are in the alphabet");
            for token in &tokens {
                prop_assert!(parsed.contains(token));
                prop_assert!(parsed.contains(&fold(token).to_ascii_uppercase()));
            }
            prop_assert!(!parsed.contains("a-token-that-nobody-registered"));
        }
    }

    #[test]
    fn the_order_of_the_input_carries_no_meaning() {
        let first = Scope::parse("example:write example:read").expect("a valid value");
        let second = Scope::parse("example:read example:write").expect("a valid value");
        assert_eq!(first, second);
        assert_eq!(first.to_string(), "example:read example:write");
    }

    #[test]
    fn a_duplicate_token_appears_once() {
        let scope = Scope::parse("read read READ Read").expect("a valid value");
        assert_eq!(scope.len(), 1);
        assert_eq!(scope.to_string(), "read");
    }

    #[test]
    fn the_empty_set_holds_nothing() {
        let scope = Scope::empty();
        assert!(scope.is_empty());
        assert_eq!(scope.len(), 0);
        assert_eq!(scope.to_string(), "");
        assert!(!scope.contains("read"));
    }

    #[test]
    fn a_malformed_value_is_refused() {
        assert_eq!(Scope::parse(""), Err(ScopeError::Empty));
        assert_eq!(Scope::parse(" read"), Err(ScopeError::EmptyToken));
        assert_eq!(Scope::parse("read "), Err(ScopeError::EmptyToken));
        assert_eq!(Scope::parse("read  write"), Err(ScopeError::EmptyToken));
        assert_eq!(
            Scope::parse("read\u{22}write"),
            Err(ScopeError::ForbiddenCharacter)
        );
        assert_eq!(
            Scope::parse("read\\write"),
            Err(ScopeError::ForbiddenCharacter)
        );
        assert_eq!(Scope::parse("réad"), Err(ScopeError::ForbiddenCharacter));
        assert_eq!(
            Scope::parse(&"a".repeat(MAX_TOKEN_LENGTH + 1)),
            Err(ScopeError::TokenTooLong)
        );
        let many = vec!["read"; MAX_TOKENS + 1].join(" ");
        assert_eq!(Scope::parse(&many), Err(ScopeError::TooManyTokens));
    }

    // Per ADR 0008: RFC 6749 section 3.3 permits `&`, `'`, `<`, and `>`, and
    // HTML output encoding belongs strictly to rendering adapters.
    #[test]
    fn rfc_6749_html_punctuation_bytes_are_accepted() {
        for byte in ['&', '\'', '<', '>'] {
            let value = format!("read{byte}write");
            let parsed = Scope::parse(&value).expect("RFC 6749 scope-token accepts byte");
            assert_eq!(parsed.to_string(), value);
            assert!(parsed.contains(&value));
        }
    }

    #[test]
    fn every_error_renders_without_the_received_text() {
        let errors = [
            ScopeError::Empty,
            ScopeError::EmptyToken,
            ScopeError::TooManyTokens,
            ScopeError::TokenTooLong,
            ScopeError::ForbiddenCharacter,
        ];
        for error in errors {
            let rendered = error.to_string();
            assert!(!rendered.is_empty());
            assert!(!rendered.contains("read"));
        }
        assert!(!DiscoveryScopesError::TooManyTokens.to_string().is_empty());
    }

    #[test]
    fn discovery_scopes_unions_more_than_thirty_two_distinct_tokens_across_clients() {
        let mut client_scopes = Vec::new();
        for batch in 0..4 {
            let tokens: Vec<String> = (0..20)
                .map(|index| format!("svc{batch}:scope-{index:02}"))
                .collect();
            client_scopes.push(Scope::parse(&tokens.join(" ")).expect("valid client scope"));
        }
        // Add an overlapping scope to verify deduplication.
        client_scopes.push(Scope::parse("svc0:scope-00 svc3:scope-19 openid").expect("valid"));

        let union = DiscoveryScopes::from_scopes(client_scopes.iter())
            .expect("81 distinct tokens fit below MAX_DISCOVERY_TOKENS");
        assert_eq!(union.len(), 81);
        assert!(!union.is_empty());
        let collected: Vec<&str> = union.tokens().collect();
        let mut sorted = collected.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(collected, sorted);
        assert!(collected.contains(&"openid"));
    }

    #[test]
    fn discovery_scopes_enforces_exact_1024_token_ceiling_without_panicking() {
        // 32 clients * 32 unique tokens = exactly 1,024 distinct tokens.
        let mut exact_scopes = Vec::new();
        for client_idx in 0..32 {
            let tokens: Vec<String> = (0..32)
                .map(|tok_idx| format!("c{client_idx:02}:t{tok_idx:02}"))
                .collect();
            exact_scopes.push(Scope::parse(&tokens.join(" ")).expect("32 tokens per client"));
        }
        // Adding duplicate tokens does not breach the 1,024 distinct limit.
        exact_scopes.push(Scope::parse("c00:t00 c31:t31").expect("duplicate tokens"));

        let at_limit = DiscoveryScopes::from_scopes(exact_scopes.iter())
            .expect("1,024 distinct tokens succeed");
        assert_eq!(at_limit.len(), MAX_DISCOVERY_TOKENS);

        // Adding a 1,025th distinct token fails cleanly without panicking.
        let overflow_scope = Scope::parse("overflow:token").expect("valid scope");
        exact_scopes.push(overflow_scope);
        assert_eq!(
            DiscoveryScopes::from_scopes(exact_scopes.iter()),
            Err(DiscoveryScopesError::TooManyTokens)
        );
    }

    #[test]
    fn discovery_scopes_empty_and_from_scope_preserve_canonical_order() {
        let empty = DiscoveryScopes::empty();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.to_string(), "");

        let single = Scope::parse("Write Read").expect("valid scope");
        let converted = DiscoveryScopes::from_scope(&single);
        assert_eq!(converted.len(), 2);
        assert_eq!(converted.to_string(), "read write");
        assert_eq!(
            converted.tokens().collect::<Vec<_>>(),
            vec!["read", "write"]
        );
    }

    proptest! {
        #[test]
        fn discovery_scopes_union_is_order_independent_and_bounded(
            client_count in 1usize..=40,
            tokens_per_client in 1usize..=32,
        ) {
            let mut scopes = Vec::with_capacity(client_count);
            for c in 0..client_count {
                let raw = (0..tokens_per_client)
                    .map(|t| format!("k{c:02}:{t:02}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                scopes.push(Scope::parse(&raw).expect("valid client scope"));
            }
            let total_distinct = client_count * tokens_per_client;
            let forward = DiscoveryScopes::from_scopes(scopes.iter());
            let reverse = DiscoveryScopes::from_scopes(scopes.iter().rev());
            if total_distinct <= MAX_DISCOVERY_TOKENS {
                let fwd = forward.expect("within MAX_DISCOVERY_TOKENS");
                let rev = reverse.expect("within MAX_DISCOVERY_TOKENS");
                prop_assert_eq!(&fwd, &rev);
                prop_assert_eq!(fwd.len(), total_distinct);
            } else {
                prop_assert_eq!(forward, Err(DiscoveryScopesError::TooManyTokens));
                prop_assert_eq!(reverse, Err(DiscoveryScopesError::TooManyTokens));
            }
        }
    }
}
