//! Federated external identity provider policies, URLs, subject matching
//! rules, and replay policies for RFC 8693 token exchange and RFC 7523 section
//! 2.1 `jwt-bearer` grants.
//!
//! # Security invariant
//!
//! Every external issuer URL and endpoint URL enforces strict `https://`
//! framing without userinfo or fragments, every algorithm list is closed over
//! verify-only [`ExternalAlgorithm`] values, every subject rule is bounded and
//! validated against visible ASCII, and every [`TrustedIssuer`] passes
//! [`TrustedIssuer::build`] before entering storage or verification.

use core::fmt;
use core::str::FromStr;
use std::borrow::Cow;

use thiserror::Error;

use crate::client::{IdentifierFault, identifier_fault};
use crate::external_key::{ExternalAlgorithm, ExternalKeySet};
use crate::scope::Scope;
use crate::time::Lifetime;
use crate::uri::{self, ParsedUri, UriError};

/// Maximum accepted byte length of an external issuer or endpoint URL.
pub const MAX_EXTERNAL_URL_BYTES: usize = 512;

/// Maximum accepted byte length of one external subject pattern or audience
/// string.
pub const MAX_EXTERNAL_CLAIM_BYTES: usize = 256;

/// Maximum number of accepted extra audience values configured on one
/// [`TrustedIssuer`].
pub const MAX_ACCEPTED_AUDIENCES: usize = 16;

/// Maximum number of subject match rules configured on one [`TrustedIssuer`].
pub const MAX_SUBJECT_RULES: usize = 32;

/// Maximum number of allowed verification algorithms configured on one
/// [`TrustedIssuer`].
pub const MAX_ALLOWED_EXTERNAL_ALGORITHMS: usize = 8;

/// Minimum accepted `max_token_age` lifetime for external assertions (1 second).
pub const MIN_EXTERNAL_MAX_TOKEN_AGE_SECONDS: u64 = 1;

/// Maximum accepted `max_token_age` lifetime for external assertions (24 hours).
pub const MAX_EXTERNAL_MAX_TOKEN_AGE_SECONDS: u64 = 86_400;

/// Default `max_token_age` lifetime for external assertions (1 hour).
pub const DEFAULT_EXTERNAL_MAX_TOKEN_AGE_SECONDS: u64 = 3_600;

/// Unique identifier of one registered [`TrustedIssuer`].
///
/// Uses the same bounded RFC 3986 unreserved alphabet (`1..=64` bytes) as
/// [`crate::ClientId`] while remaining distinct at compile time.
///
/// # Security invariant
///
/// Distinct from [`crate::ClientId`] and [`crate::PrincipalId`] at compile
/// time, so an external issuer identifier cannot stand where a client or
/// principal identifier belongs.
///
/// ```compile_fail,E0308
/// # use carozo::{ClientId, TrustedIssuerId};
/// let issuer_id = TrustedIssuerId::parse("k8s-prod").unwrap();
/// let _client: ClientId = issuer_id;
/// ```
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrustedIssuerId(String);

impl TrustedIssuerId {
    /// Parses a trusted issuer identifier (`1..=64` unreserved ASCII bytes).
    ///
    /// # Error Conditions
    ///
    /// Returns [`TrustedIssuerIdError`] when the input is empty, exceeds 64
    /// bytes, or contains any byte outside `[A-Za-z0-9._~-]`.
    pub fn parse(value: &str) -> Result<TrustedIssuerId, TrustedIssuerIdError> {
        match identifier_fault(value) {
            None => Ok(TrustedIssuerId(value.to_owned())),
            Some(IdentifierFault::Empty) => Err(TrustedIssuerIdError::Empty),
            Some(IdentifierFault::TooLong) => Err(TrustedIssuerIdError::TooLong),
            Some(IdentifierFault::ForbiddenCharacter) => {
                Err(TrustedIssuerIdError::ForbiddenCharacter)
            }
        }
    }

    /// Returns the identifier bytes as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TrustedIssuerId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for TrustedIssuerId {
    type Err = TrustedIssuerIdError;

    fn from_str(value: &str) -> Result<TrustedIssuerId, TrustedIssuerIdError> {
        TrustedIssuerId::parse(value)
    }
}

/// Reason that a [`TrustedIssuerId`] was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum TrustedIssuerIdError {
    /// The identifier is empty.
    #[error("the trusted issuer identifier is empty")]
    Empty,
    /// The identifier exceeds 64 bytes.
    #[error("the trusted issuer identifier exceeds 64 bytes")]
    TooLong,
    /// The identifier carries a character outside `[A-Za-z0-9._~-]`.
    #[error("the trusted issuer identifier carries a forbidden character")]
    ForbiddenCharacter,
}

/// Exact `https://` issuer identifier (`iss`) published by an external identity
/// provider.
///
/// # Security invariant
///
/// Enforces the `https` scheme, valid host, optional canonical port, and zero
/// userinfo, query, or fragment components while preserving exact configured
/// bytes for byte-for-byte `iss` comparison.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExternalIssuerUrl(String);

impl ExternalIssuerUrl {
    /// Parses a validated external `https://` issuer URL.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ExternalUrlError`] when the URL is empty, exceeds
    /// [`MAX_EXTERNAL_URL_BYTES`], does not use `https`, or carries userinfo,
    /// a query, a fragment, or disallowed bytes.
    pub fn parse(value: &str) -> Result<ExternalIssuerUrl, ExternalUrlError> {
        validate_external_https_url(value, false)?;
        Ok(ExternalIssuerUrl(value.to_owned()))
    }

    /// Returns the exact configured issuer URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the parsed structural URI components of this issuer URL.
    #[must_use]
    pub fn parsed(&self) -> ParsedUri<'_> {
        uri::parse(&self.0).expect("ExternalIssuerUrl is validated on construction")
    }
}

impl fmt::Display for ExternalIssuerUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ExternalIssuerUrl {
    type Err = ExternalUrlError;

    fn from_str(value: &str) -> Result<ExternalIssuerUrl, ExternalUrlError> {
        ExternalIssuerUrl::parse(value)
    }
}

/// Validated `https://` endpoint URL used to fetch an external issuer's public
/// verification key set.
///
/// # Security invariant
///
/// Enforces the `https` scheme, valid host, optional canonical port, and zero
/// userinfo or fragment components so outbound fetch adapters receive a
/// structurally bounded HTTPS target before applying DNS and IP SSRF guards.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct HttpsEndpointUrl(String);

impl HttpsEndpointUrl {
    /// Parses a validated `https://` endpoint URL.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ExternalUrlError`] when the URL is empty, exceeds
    /// [`MAX_EXTERNAL_URL_BYTES`], does not use `https`, or carries userinfo,
    /// a fragment, or disallowed bytes.
    pub fn parse(value: &str) -> Result<HttpsEndpointUrl, ExternalUrlError> {
        validate_external_https_url(value, true)?;
        Ok(HttpsEndpointUrl(value.to_owned()))
    }

    /// Returns the exact endpoint URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the parsed structural URI components of this endpoint URL.
    #[must_use]
    pub fn parsed(&self) -> ParsedUri<'_> {
        uri::parse(&self.0).expect("HttpsEndpointUrl is validated on construction")
    }

    /// Returns the authority component (`host` or `host:port`) without userinfo.
    #[must_use]
    pub fn authority(&self) -> &str {
        self.parsed().authority()
    }

    /// Returns the host component, retaining square brackets for IPv6 literals.
    #[must_use]
    pub fn host(&self) -> &str {
        self.parsed().host()
    }

    /// Returns the host component with surrounding brackets removed for IPv6
    /// literals.
    #[must_use]
    pub fn unbracketed_host(&self) -> &str {
        self.parsed().unbracketed_host()
    }

    /// Returns the effective TCP port, defaulting to `443` when omitted.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.parsed().port().unwrap_or(443)
    }

    /// Returns the origin-form request target (`path` plus optional `?query`)
    /// guaranteed to start with `/`.
    ///
    /// For query-only URLs such as `https://idp.example?v=1`, returns
    /// `"/?v=1"` so HTTP/1.1 request lines and HTTP/2 `:path` headers remain
    /// valid.
    #[must_use]
    pub fn path_and_query(&self) -> Cow<'_, str> {
        self.parsed().origin_form_target()
    }
}

impl fmt::Display for HttpsEndpointUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for HttpsEndpointUrl {
    type Err = ExternalUrlError;

    fn from_str(value: &str) -> Result<HttpsEndpointUrl, ExternalUrlError> {
        HttpsEndpointUrl::parse(value)
    }
}

/// Validates an external `https://` URL using the single URI byte scanner.
fn validate_external_https_url(value: &str, allow_query: bool) -> Result<(), ExternalUrlError> {
    if value.is_empty() {
        return Err(ExternalUrlError::Empty);
    }
    if value.len() > MAX_EXTERNAL_URL_BYTES {
        return Err(ExternalUrlError::TooLong);
    }
    let parsed = uri::parse(value).map_err(|error| match error {
        UriError::Empty => ExternalUrlError::Empty,
        UriError::ForbiddenByte => ExternalUrlError::UnsupportedCharacter,
        UriError::NotAbsolute => ExternalUrlError::NotAbsolute,
        UriError::UserInfo => ExternalUrlError::UserInfo,
        UriError::EmptyHost => ExternalUrlError::EmptyHost,
        UriError::MalformedHost => ExternalUrlError::MalformedHost,
        UriError::InvalidPort => ExternalUrlError::InvalidPort,
    })?;
    if !parsed.scheme.eq_ignore_ascii_case("https") {
        return Err(ExternalUrlError::InsecureOrUnsupportedScheme);
    }
    if parsed.fragment.is_some() {
        return Err(ExternalUrlError::Fragment);
    }
    if !allow_query && parsed.query.is_some() {
        return Err(ExternalUrlError::Query);
    }
    if !value
        .bytes()
        .all(|byte| is_external_url_byte(byte, allow_query))
    {
        return Err(ExternalUrlError::UnsupportedCharacter);
    }
    Ok(())
}

/// Reports whether `byte` is permitted inside an external HTTPS URL.
const fn is_external_url_byte(byte: u8, allow_query: bool) -> bool {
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
    ) || (allow_query && byte == b'?')
}

/// Reason that an [`ExternalIssuerUrl`] or [`HttpsEndpointUrl`] was refused.
///
/// # Security invariant
///
/// Carries zero untrusted URL bytes so errors cannot echo input.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ExternalUrlError {
    /// The URL is empty.
    #[error("the external URL is empty")]
    Empty,
    /// The URL exceeds [`MAX_EXTERNAL_URL_BYTES`].
    #[error("the external URL exceeds 512 bytes")]
    TooLong,
    /// The URL is not an absolute URL with a scheme and authority.
    #[error("the external URL is not an absolute URL")]
    NotAbsolute,
    /// The URL scheme is not `https`.
    #[error("the external URL must use the https scheme")]
    InsecureOrUnsupportedScheme,
    /// The URL carries a userinfo component.
    #[error("the external URL must not carry userinfo")]
    UserInfo,
    /// The URL carries no host.
    #[error("the external URL names no host")]
    EmptyHost,
    /// The URL names a malformed host.
    #[error("the external URL names a malformed host")]
    MalformedHost,
    /// The URL carries a malformed or out-of-range port.
    #[error("the external URL carries an invalid port")]
    InvalidPort,
    /// The URL carries a query component where none is permitted.
    #[error("the external issuer URL must not carry a query component")]
    Query,
    /// The URL carries a fragment component.
    #[error("the external URL must not carry a fragment component")]
    Fragment,
    /// The URL carries a disallowed byte.
    #[error("the external URL carries a forbidden character")]
    UnsupportedCharacter,
}

/// Source of public verification keys for one [`TrustedIssuer`].
///
/// # Security invariant
///
/// Every external issuer resolves keys either from a pinned static
/// [`ExternalKeySet`] or from one validated `https://` endpoint URL fetched
/// through [`crate::ExternalKeyDirectory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExternalKeySource {
    /// Fetch and cache the external verification key set from this `https://`
    /// endpoint URL.
    JwksUri(HttpsEndpointUrl),
    /// Verify assertions strictly against this pinned static verification key
    /// set without outbound network fetches.
    StaticKeys(ExternalKeySet),
}

/// Cache-refresh directive passed to [`crate::ExternalKeyDirectory`].
///
/// # Security invariant
///
/// Separating normal cached lookups from one-shot unknown-key refreshes
/// enables adapters to enforce singleflight coalescing and refresh cooldowns
/// without exposing cache internals to `carozo`.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum KeyFetchMode {
    /// Return a live cached verification key set when available.
    Cached,
    /// Request a bounded refresh because an incoming assertion named an
    /// unrecognized key identifier (`kid`).
    RefreshOnUnknownKey,
}

/// Replay protection policy enforced on external federated assertions for one
/// [`TrustedIssuer`].
///
/// # Security invariant
///
/// Defaults to [`ExternalReplayPolicy::EnforceIfJtiPresent`] so assertions
/// with `jti` are always single-use while Kubernetes and SPIFFE assertions
/// without `jti` still interoperate unless the operator opts into
/// [`ExternalReplayPolicy::RequireUniqueJti`] or
/// [`ExternalReplayPolicy::SingleUseTokenDigest`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub enum ExternalReplayPolicy {
    /// Require a `jti` claim on every assertion and reject any repeated
    /// `(issuer_id, jti)` until expiry.
    RequireUniqueJti,
    /// Enforce single-use replay protection whenever `jti` is present, and
    /// permit short-lived assertions that omit `jti`.
    #[default]
    EnforceIfJtiPresent,
    /// Enforce single-use replay protection on every assertion by recording
    /// the domain-separated SHA-256 digest of the compact assertion until
    /// expiry.
    SingleUseTokenDigest,
}

impl ExternalReplayPolicy {
    /// Returns the stable lowercase label for this replay policy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ExternalReplayPolicy::RequireUniqueJti => "require_unique_jti",
            ExternalReplayPolicy::EnforceIfJtiPresent => "enforce_if_jti_present",
            ExternalReplayPolicy::SingleUseTokenDigest => "single_use_token_digest",
        }
    }

    /// Parses a stored or configured replay policy label.
    #[must_use]
    pub fn parse(value: &str) -> Option<ExternalReplayPolicy> {
        match value {
            "require_unique_jti" => Some(ExternalReplayPolicy::RequireUniqueJti),
            "enforce_if_jti_present" => Some(ExternalReplayPolicy::EnforceIfJtiPresent),
            "single_use_token_digest" => Some(ExternalReplayPolicy::SingleUseTokenDigest),
            _ => None,
        }
    }
}

impl fmt::Display for ExternalReplayPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Internal validated representation sealed inside [`SubjectMatchRule`].
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum SubjectMatchRuleInner {
    Exact(String),
    Prefix(String),
    Any,
}

/// Borrowed view of a validated [`SubjectMatchRule`].
///
/// # Security invariant
///
/// Exposes validated subject match patterns for inspection and serialization
/// without permitting direct construction of unvalidated rules.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum SubjectMatchRuleRef<'a> {
    /// Match only when `sub` equals this exact string byte for byte.
    Exact(&'a str),
    /// Match when `sub` starts with this exact byte prefix.
    Prefix(&'a str),
    /// Match any validated non-empty external `sub` claim.
    Any,
}

/// Rule matching an external assertion's `sub` claim without regular
/// expressions.
///
/// # Security invariant
///
/// Evaluation runs in linear time over exact byte prefixes or byte equality
/// with zero backtracking. The internal representation is sealed so every
/// pattern string passes bounded visible-ASCII validation (`1..=256` bytes) at
/// construction.
///
/// ```compile_fail,E0423
/// # use carozo::SubjectMatchRule;
/// let _forged = SubjectMatchRule::Exact(String::from("bad space"));
/// ```
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct SubjectMatchRule(SubjectMatchRuleInner);

impl SubjectMatchRule {
    /// Constructs a validated exact subject match rule.
    ///
    /// # Error Conditions
    ///
    /// Returns [`SubjectMatchError`] when `value` is empty, exceeds
    /// [`MAX_EXTERNAL_CLAIM_BYTES`], or carries whitespace or control bytes.
    pub fn exact(value: &str) -> Result<SubjectMatchRule, SubjectMatchError> {
        validate_external_claim_str(value)?;
        Ok(SubjectMatchRule(SubjectMatchRuleInner::Exact(
            value.to_owned(),
        )))
    }

    /// Constructs a validated prefix subject match rule.
    ///
    /// # Error Conditions
    ///
    /// Returns [`SubjectMatchError`] when `value` is empty, exceeds
    /// [`MAX_EXTERNAL_CLAIM_BYTES`], or carries whitespace or control bytes.
    pub fn prefix(value: &str) -> Result<SubjectMatchRule, SubjectMatchError> {
        validate_external_claim_str(value)?;
        Ok(SubjectMatchRule(SubjectMatchRuleInner::Prefix(
            value.to_owned(),
        )))
    }

    /// Constructs a rule matching any validated external `sub` claim.
    #[must_use]
    pub const fn any() -> SubjectMatchRule {
        SubjectMatchRule(SubjectMatchRuleInner::Any)
    }

    /// Returns a borrowed view of this validated subject match rule.
    #[must_use]
    pub fn as_ref(&self) -> SubjectMatchRuleRef<'_> {
        match &self.0 {
            SubjectMatchRuleInner::Exact(expected) => SubjectMatchRuleRef::Exact(expected.as_str()),
            SubjectMatchRuleInner::Prefix(prefix) => SubjectMatchRuleRef::Prefix(prefix.as_str()),
            SubjectMatchRuleInner::Any => SubjectMatchRuleRef::Any,
        }
    }

    /// Reports whether `subject` satisfies this rule.
    #[must_use]
    pub fn matches(&self, subject: &str) -> bool {
        match &self.0 {
            SubjectMatchRuleInner::Exact(expected) => subject == expected,
            SubjectMatchRuleInner::Prefix(prefix) => subject.starts_with(prefix.as_str()),
            SubjectMatchRuleInner::Any => !subject.is_empty(),
        }
    }
}

/// Validates a bounded visible ASCII claim or pattern string (`1..=256` bytes).
pub(crate) fn validate_external_claim_str(value: &str) -> Result<(), SubjectMatchError> {
    if value.is_empty() {
        return Err(SubjectMatchError::Empty);
    }
    if value.len() > MAX_EXTERNAL_CLAIM_BYTES {
        return Err(SubjectMatchError::TooLong);
    }
    if value.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(SubjectMatchError::ForbiddenCharacter);
    }
    Ok(())
}

/// Reason that a [`SubjectMatchRule`] or external claim string was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum SubjectMatchError {
    /// The string is empty.
    #[error("the subject rule pattern is empty")]
    Empty,
    /// The string exceeds [`MAX_EXTERNAL_CLAIM_BYTES`].
    #[error("the subject rule pattern exceeds 256 bytes")]
    TooLong,
    /// The string carries whitespace or a control byte.
    #[error("the subject rule pattern carries a forbidden character")]
    ForbiddenCharacter,
}

/// Secretless workload client authentication binding to one [`TrustedIssuer`]
/// and one [`SubjectMatchRule`].
///
/// # Security invariant
///
/// Authenticates a non-human workload through cryptographic verification of an
/// external identity provider assertion rather than a static client secret
/// while retaining full client scope, audience, lifetime, status, and quota
/// governance.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct FederatedWorkloadBinding {
    issuer_id: TrustedIssuerId,
    subject_match: SubjectMatchRule,
}

impl FederatedWorkloadBinding {
    /// Constructs a federated workload binding from a registered issuer
    /// identifier and subject rule.
    #[must_use]
    pub const fn new(
        issuer_id: TrustedIssuerId,
        subject_match: SubjectMatchRule,
    ) -> FederatedWorkloadBinding {
        FederatedWorkloadBinding {
            issuer_id,
            subject_match,
        }
    }

    /// Returns the trusted issuer identifier required for assertions.
    #[must_use]
    pub const fn issuer_id(&self) -> &TrustedIssuerId {
        &self.issuer_id
    }

    /// Returns the subject match rule enforced on verified assertion subjects.
    #[must_use]
    pub const fn subject_match(&self) -> &SubjectMatchRule {
        &self.subject_match
    }

    /// Reports whether a verified assertion from `issuer_id` with `subject`
    /// satisfies this workload binding.
    #[must_use]
    pub fn matches(&self, issuer_id: &TrustedIssuerId, subject: &str) -> bool {
        &self.issuer_id == issuer_id && self.subject_match.matches(subject)
    }
}

/// External federated grant flow authorized for one [`TrustedIssuer`].
///
/// # Security invariant
///
/// Closed enum over the supported federation grant flows so callers pass named
/// grant variants to [`ExternalAllowedGrants::from_grants`] instead of
/// positional booleans that can be transposed silently.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ExternalGrant {
    /// RFC 8693 token exchange (`urn:ietf:params:oauth:grant-type:token-exchange`).
    TokenExchange,
    /// RFC 7523 section 2.1 JWT bearer (`urn:ietf:params:oauth:grant-type:jwt-bearer`).
    JwtBearer,
    /// Identity Assertion Authorization Grant (`urn:ietf:params:oauth:token-type:id-jag`).
    IdJag,
}

/// Closed grant flags authorizing which federation flows one [`TrustedIssuer`]
/// can participate in.
///
/// # Security invariant
///
/// At least one of `token_exchange`, `jwt_bearer`, or `id_jag` is always
/// enabled, so a trusted issuer policy with zero authorized grant types is
/// unrepresentable.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct ExternalAllowedGrants {
    token_exchange: bool,
    jwt_bearer: bool,
    id_jag: bool,
}

impl ExternalAllowedGrants {
    /// Constructs a validated external grant policy from a non-empty slice of
    /// [`ExternalGrant`] variants.
    ///
    /// Duplicate entries in `grants` are idempotent.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TrustedIssuerError::EmptyAllowedGrants`] when `grants` is
    /// empty.
    pub const fn from_grants(
        grants: &[ExternalGrant],
    ) -> Result<ExternalAllowedGrants, TrustedIssuerError> {
        if grants.is_empty() {
            return Err(TrustedIssuerError::EmptyAllowedGrants);
        }
        let mut token_exchange = false;
        let mut jwt_bearer = false;
        let mut id_jag = false;
        let mut index = 0;
        while index < grants.len() {
            match grants[index] {
                ExternalGrant::TokenExchange => token_exchange = true,
                ExternalGrant::JwtBearer => jwt_bearer = true,
                ExternalGrant::IdJag => id_jag = true,
            }
            index += 1;
        }
        Ok(ExternalAllowedGrants {
            token_exchange,
            jwt_bearer,
            id_jag,
        })
    }

    /// Authorizes RFC 8693 token exchange only.
    #[must_use]
    pub const fn token_exchange_only() -> ExternalAllowedGrants {
        ExternalAllowedGrants {
            token_exchange: true,
            jwt_bearer: false,
            id_jag: false,
        }
    }

    /// Authorizes RFC 7523 section 2.1 `jwt-bearer` only.
    #[must_use]
    pub const fn jwt_bearer_only() -> ExternalAllowedGrants {
        ExternalAllowedGrants {
            token_exchange: false,
            jwt_bearer: true,
            id_jag: false,
        }
    }

    /// Authorizes Identity Assertion Authorization Grants (`oauth-id-jag+jwt`)
    /// only.
    #[must_use]
    pub const fn id_jag_only() -> ExternalAllowedGrants {
        ExternalAllowedGrants {
            token_exchange: false,
            jwt_bearer: false,
            id_jag: true,
        }
    }

    /// Authorizes both RFC 8693 token exchange and RFC 7523 section 2.1
    /// `jwt-bearer` with `id_jag` disabled.
    #[must_use]
    pub const fn both() -> ExternalAllowedGrants {
        ExternalAllowedGrants {
            token_exchange: true,
            jwt_bearer: true,
            id_jag: false,
        }
    }

    /// Enables Identity Assertion Authorization Grants (`oauth-id-jag+jwt`)
    /// on this external grant policy.
    #[must_use]
    pub const fn with_id_jag(mut self) -> ExternalAllowedGrants {
        self.id_jag = true;
        self
    }

    /// Reports whether RFC 8693 token exchange is authorized for this issuer.
    #[must_use]
    pub const fn allows_token_exchange(self) -> bool {
        self.token_exchange
    }

    /// Reports whether RFC 7523 section 2.1 `jwt-bearer` is authorized for
    /// this issuer.
    #[must_use]
    pub const fn allows_jwt_bearer(self) -> bool {
        self.jwt_bearer
    }

    /// Reports whether Identity Assertion Authorization Grants
    /// (`oauth-id-jag+jwt`) are authorized for this issuer.
    #[must_use]
    pub const fn allows_id_jag(self) -> bool {
        self.id_jag
    }
}

/// Unvalidated parameters submitted to [`TrustedIssuer::build`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedIssuerSpec {
    /// Unique identifier for this trusted issuer policy.
    pub id: TrustedIssuerId,
    /// Exact external `iss` URL verified byte for byte against assertions.
    pub issuer_url: ExternalIssuerUrl,
    /// Verification key source (validated `https://` JWKS URI or pinned static
    /// keys).
    pub key_source: ExternalKeySource,
    /// Non-empty set of verify-only asymmetric algorithms accepted from this
    /// issuer.
    pub allowed_algorithms: Vec<ExternalAlgorithm>,
    /// Additional accepted `aud` claim values beyond the local issuer and
    /// token endpoint URL.
    pub accepted_audiences: Vec<String>,
    /// Grant types permitted for assertions from this issuer.
    pub allowed_grants: ExternalAllowedGrants,
    /// Maximum scope ceiling permitted when exchanging assertions from this
    /// issuer.
    pub allowed_scopes: Scope,
    /// Non-empty list of subject match rules permitted for assertions from
    /// this issuer.
    pub subject_rules: Vec<SubjectMatchRule>,
    /// Replay protection policy applied to assertions from this issuer.
    pub replay_policy: ExternalReplayPolicy,
    /// Maximum accepted assertion age (`now - iat` and `exp - iat`).
    pub max_token_age: Lifetime,
    /// Whether this trusted issuer is currently enabled for verification.
    pub enabled: bool,
}

/// Validated external identity provider federation policy aggregate.
///
/// # Security invariant
///
/// Every [`TrustedIssuer`] passes [`TrustedIssuer::build`]: it carries a
/// non-empty deduplicated list of verify-only [`ExternalAlgorithm`] values,
/// bounded deduplicated extra audience strings, at least one allowed grant, at
/// least one allowed scope, at least one [`SubjectMatchRule`], and a bounded
/// `max_token_age` in `1..=86_400` seconds. Disabled issuers (`enabled ==
/// false`) fail closed during token verification without deleting configuration
/// history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedIssuer {
    id: TrustedIssuerId,
    issuer_url: ExternalIssuerUrl,
    key_source: ExternalKeySource,
    allowed_algorithms: Vec<ExternalAlgorithm>,
    accepted_audiences: Vec<String>,
    allowed_grants: ExternalAllowedGrants,
    allowed_scopes: Scope,
    subject_rules: Vec<SubjectMatchRule>,
    replay_policy: ExternalReplayPolicy,
    max_token_age: Lifetime,
    enabled: bool,
}

impl TrustedIssuer {
    /// Validates and builds one [`TrustedIssuer`] from `spec`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TrustedIssuerError`] when `allowed_algorithms`,
    /// `accepted_audiences`, `allowed_scopes`, `subject_rules`, or
    /// `max_token_age` violates domain bounds.
    pub fn build(spec: TrustedIssuerSpec) -> Result<TrustedIssuer, TrustedIssuerError> {
        if spec.allowed_algorithms.is_empty() {
            return Err(TrustedIssuerError::EmptyAllowedAlgorithms);
        }
        let mut allowed_algorithms = Vec::with_capacity(spec.allowed_algorithms.len());
        for alg in spec.allowed_algorithms {
            if !allowed_algorithms.contains(&alg) {
                allowed_algorithms.push(alg);
            }
        }
        if allowed_algorithms.len() > MAX_ALLOWED_EXTERNAL_ALGORITHMS {
            return Err(TrustedIssuerError::TooManyAllowedAlgorithms);
        }

        if spec.accepted_audiences.len() > MAX_ACCEPTED_AUDIENCES {
            return Err(TrustedIssuerError::TooManyAcceptedAudiences);
        }
        let mut accepted_audiences = Vec::with_capacity(spec.accepted_audiences.len());
        for aud in spec.accepted_audiences {
            validate_external_claim_str(&aud)
                .map_err(|_| TrustedIssuerError::InvalidAcceptedAudience)?;
            if !accepted_audiences.contains(&aud) {
                accepted_audiences.push(aud);
            }
        }

        if spec.allowed_scopes.is_empty() {
            return Err(TrustedIssuerError::EmptyAllowedScopes);
        }

        if spec.subject_rules.is_empty() {
            return Err(TrustedIssuerError::EmptySubjectRules);
        }
        if spec.subject_rules.len() > MAX_SUBJECT_RULES {
            return Err(TrustedIssuerError::TooManySubjectRules);
        }

        let min_ms = MIN_EXTERNAL_MAX_TOKEN_AGE_SECONDS * 1_000;
        let max_ms = MAX_EXTERNAL_MAX_TOKEN_AGE_SECONDS * 1_000;
        if !(min_ms..=max_ms).contains(&spec.max_token_age.as_millis()) {
            return Err(TrustedIssuerError::MaxTokenAgeOutOfRange);
        }

        Ok(TrustedIssuer {
            id: spec.id,
            issuer_url: spec.issuer_url,
            key_source: spec.key_source,
            allowed_algorithms,
            accepted_audiences,
            allowed_grants: spec.allowed_grants,
            allowed_scopes: spec.allowed_scopes,
            subject_rules: spec.subject_rules,
            replay_policy: spec.replay_policy,
            max_token_age: spec.max_token_age,
            enabled: spec.enabled,
        })
    }

    /// Returns the unique trusted issuer identifier.
    #[must_use]
    pub const fn id(&self) -> &TrustedIssuerId {
        &self.id
    }

    /// Returns the exact external issuer URL (`iss`).
    #[must_use]
    pub const fn issuer_url(&self) -> &ExternalIssuerUrl {
        &self.issuer_url
    }

    /// Returns the verification key source.
    #[must_use]
    pub const fn key_source(&self) -> &ExternalKeySource {
        &self.key_source
    }

    /// Returns the accepted verification algorithms.
    #[must_use]
    pub fn allowed_algorithms(&self) -> &[ExternalAlgorithm] {
        &self.allowed_algorithms
    }

    /// Reports whether `algorithm` is permitted for this issuer.
    #[must_use]
    pub fn allows_algorithm(&self, algorithm: ExternalAlgorithm) -> bool {
        self.allowed_algorithms.contains(&algorithm)
    }

    /// Returns the additional accepted `aud` values beyond the local issuer
    /// and token endpoint URL.
    #[must_use]
    pub fn accepted_audiences(&self) -> &[String] {
        &self.accepted_audiences
    }

    /// Returns the authorized external grant flags.
    #[must_use]
    pub const fn allowed_grants(&self) -> ExternalAllowedGrants {
        self.allowed_grants
    }

    /// Returns the maximum scope ceiling for assertions from this issuer.
    #[must_use]
    pub const fn allowed_scopes(&self) -> &Scope {
        &self.allowed_scopes
    }

    /// Returns the configured subject match rules.
    #[must_use]
    pub fn subject_rules(&self) -> &[SubjectMatchRule] {
        &self.subject_rules
    }

    /// Reports whether `subject` matches at least one configured rule.
    #[must_use]
    pub fn matches_subject(&self, subject: &str) -> bool {
        self.subject_rules.iter().any(|rule| rule.matches(subject))
    }

    /// Returns the replay protection policy enforced for this issuer.
    #[must_use]
    pub const fn replay_policy(&self) -> ExternalReplayPolicy {
        self.replay_policy
    }

    /// Returns the maximum accepted assertion age.
    #[must_use]
    pub const fn max_token_age(&self) -> Lifetime {
        self.max_token_age
    }

    /// Reports whether this issuer is currently enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }
}

/// Reason that a [`TrustedIssuer`] configuration was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum TrustedIssuerError {
    /// Neither `token_exchange` nor `jwt_bearer` was enabled.
    #[error("a trusted issuer must authorize at least one grant type")]
    EmptyAllowedGrants,
    /// Zero allowed verification algorithms were supplied.
    #[error("a trusted issuer must allow at least one verification algorithm")]
    EmptyAllowedAlgorithms,
    /// More than [`MAX_ALLOWED_EXTERNAL_ALGORITHMS`] algorithms were supplied.
    #[error("a trusted issuer exceeds the maximum allowed algorithm count")]
    TooManyAllowedAlgorithms,
    /// More than [`MAX_ACCEPTED_AUDIENCES`] audiences were supplied.
    #[error("a trusted issuer exceeds the maximum accepted audience count")]
    TooManyAcceptedAudiences,
    /// An accepted audience string was empty, overlong, or carried invalid bytes.
    #[error("a trusted issuer accepted audience entry is invalid")]
    InvalidAcceptedAudience,
    /// Zero allowed scopes were supplied.
    #[error("a trusted issuer must allow at least one scope")]
    EmptyAllowedScopes,
    /// Zero subject match rules were supplied.
    #[error("a trusted issuer must define at least one subject match rule")]
    EmptySubjectRules,
    /// More than [`MAX_SUBJECT_RULES`] subject match rules were supplied.
    #[error("a trusted issuer exceeds the maximum subject match rule count")]
    TooManySubjectRules,
    /// `max_token_age` lies outside `1..=86_400` seconds.
    #[error("trusted issuer max_token_age must be between 1 and 86400 seconds")]
    MaxTokenAgeOutOfRange,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_urls_enforce_https_and_structural_bounds() {
        assert_eq!(
            ExternalIssuerUrl::parse("https://token.actions.githubusercontent.com")
                .unwrap()
                .as_str(),
            "https://token.actions.githubusercontent.com"
        );
        assert!(ExternalIssuerUrl::parse("http://insecure.example").is_err());
        assert!(ExternalIssuerUrl::parse("https://issuer.example?a=1").is_err());
        assert!(ExternalIssuerUrl::parse("https://issuer.example#frag").is_err());
        assert!(ExternalIssuerUrl::parse("https://user@issuer.example").is_err());

        assert!(
            HttpsEndpointUrl::parse("https://issuer.example/.well-known/jwks.json?v=1").is_ok()
        );
        assert!(HttpsEndpointUrl::parse("http://issuer.example/jwks").is_err());
        assert!(HttpsEndpointUrl::parse("https://issuer.example/jwks#frag").is_err());

        // Uppercase scheme and query-only endpoint URLs normalize origin-form targets cleanly.
        let uppercase_query = HttpsEndpointUrl::parse("HTTPS://IDP.EXAMPLE:8443?v=1").unwrap();
        assert_eq!(uppercase_query.parsed().scheme(), "HTTPS");
        assert_eq!(uppercase_query.authority(), "IDP.EXAMPLE:8443");
        assert_eq!(uppercase_query.host(), "IDP.EXAMPLE");
        assert_eq!(uppercase_query.unbracketed_host(), "IDP.EXAMPLE");
        assert_eq!(uppercase_query.port(), 8443);
        assert_eq!(uppercase_query.path_and_query().as_ref(), "/?v=1");

        // IPv6 literal endpoint exposes bracketed and unbracketed hosts cleanly.
        let ipv6_endpoint = HttpsEndpointUrl::parse("https://[::1]:8443/jwks").unwrap();
        assert_eq!(ipv6_endpoint.authority(), "[::1]:8443");
        assert_eq!(ipv6_endpoint.host(), "[::1]");
        assert_eq!(ipv6_endpoint.unbracketed_host(), "::1");
        assert_eq!(ipv6_endpoint.port(), 8443);
        assert_eq!(ipv6_endpoint.path_and_query().as_ref(), "/jwks");

        // Default HTTPS port and root path.
        let default_port = HttpsEndpointUrl::parse("https://idp.example").unwrap();
        assert_eq!(default_port.authority(), "idp.example");
        assert_eq!(default_port.port(), 443);
        assert_eq!(default_port.path_and_query().as_ref(), "/");
    }

    #[test]
    fn subject_match_rules_and_trusted_issuer_validation() {
        let exact = SubjectMatchRule::exact("system:serviceaccount:prod:payments").unwrap();
        assert_eq!(
            exact.as_ref(),
            SubjectMatchRuleRef::Exact("system:serviceaccount:prod:payments")
        );
        assert!(exact.matches("system:serviceaccount:prod:payments"));
        assert!(!exact.matches("system:serviceaccount:prod:payments-2"));

        let prefix = SubjectMatchRule::prefix("spiffe://prod.example/ns/payments/").unwrap();
        assert_eq!(
            prefix.as_ref(),
            SubjectMatchRuleRef::Prefix("spiffe://prod.example/ns/payments/")
        );
        assert_eq!(SubjectMatchRule::any().as_ref(), SubjectMatchRuleRef::Any);
        assert!(prefix.matches("spiffe://prod.example/ns/payments/sa/checkout"));
        assert!(!prefix.matches("spiffe://staging.example/ns/payments/sa/checkout"));

        assert!(SubjectMatchRule::exact("").is_err());
        assert!(SubjectMatchRule::prefix("has space").is_err());

        let issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id: TrustedIssuerId::parse("k8s-prod").unwrap(),
            issuer_url: ExternalIssuerUrl::parse("https://kubernetes.default.svc.cluster.local")
                .unwrap(),
            key_source: ExternalKeySource::JwksUri(
                HttpsEndpointUrl::parse(
                    "https://kubernetes.default.svc.cluster.local/openid/v1/jwks",
                )
                .unwrap(),
            ),
            allowed_algorithms: vec![ExternalAlgorithm::Rs256, ExternalAlgorithm::Es256],
            accepted_audiences: vec![String::from("iam-workload-api")],
            allowed_grants: ExternalAllowedGrants::both(),
            allowed_scopes: Scope::parse("api:read api:write").unwrap(),
            subject_rules: vec![exact, prefix],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(3_600_000),
            enabled: true,
        })
        .expect("valid trusted issuer");
        assert!(issuer.allows_algorithm(ExternalAlgorithm::Rs256));
        assert!(!issuer.allows_algorithm(ExternalAlgorithm::Ps256));
        assert!(issuer.matches_subject("system:serviceaccount:prod:payments"));
        assert!(issuer.matches_subject("spiffe://prod.example/ns/payments/sa/web"));
        assert!(!issuer.matches_subject("spiffe://other.example/ns/payments/sa/web"));

        assert_eq!(
            ExternalAllowedGrants::from_grants(&[]),
            Err(TrustedIssuerError::EmptyAllowedGrants)
        );
        let all_external = ExternalAllowedGrants::from_grants(&[
            ExternalGrant::TokenExchange,
            ExternalGrant::JwtBearer,
            ExternalGrant::IdJag,
        ])
        .unwrap();
        assert!(all_external.allows_token_exchange());
        assert!(all_external.allows_jwt_bearer());
        assert!(all_external.allows_id_jag());

        let empty_scopes_err = TrustedIssuer::build(TrustedIssuerSpec {
            id: TrustedIssuerId::parse("k8s-empty-scopes").unwrap(),
            issuer_url: ExternalIssuerUrl::parse("https://k8s-empty.example.test").unwrap(),
            key_source: ExternalKeySource::JwksUri(
                HttpsEndpointUrl::parse("https://k8s-empty.example.test/jwks").unwrap(),
            ),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: Vec::new(),
            allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
            allowed_scopes: Scope::empty(),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(3_600_000),
            enabled: true,
        });
        assert_eq!(
            empty_scopes_err,
            Err(TrustedIssuerError::EmptyAllowedScopes)
        );
    }
}
