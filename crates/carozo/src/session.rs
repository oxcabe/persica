//! The authenticated session, the parked authorization request, and the
//! values that identify them.

use core::fmt;
use core::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::audience::Audience;
use crate::authorization_details::{AuthorizationDetails, GrantedPermissions};
use crate::client::ClientIdentifier;
use crate::digest::{SessionHash, decode_canonical_base64url_secret};
use crate::entropy::IDENTIFIER_LENGTH;
use crate::key::JwkThumbprint;
use crate::mfa::{Acr, AuthStrength};
use crate::principal::PrincipalId;
use crate::redirect::Redirect;
use crate::scope::Scope;
use crate::time::Timestamp;

/// The longest accepted client state value, in bytes.
const STATE_MAX_LENGTH: usize = 512;

/// The longest accepted OpenID Connect `nonce` value, in bytes.
const NONCE_MAX_LENGTH: usize = 512;

/// Maximum accepted `max_age` value in seconds (one year).
const MAX_AGE_CEILING_SECONDS: u64 = 31_536_000;

/// An OpenID Connect `nonce` value passed unmodified from an authentication
/// request into the issued ID token (OpenID Connect Core 1.0 section 2).
///
/// # Security invariant
///
/// Bounded to 1..=512 visible ASCII bytes (`%x21..=%x7E`) by a linear scan, so
/// control characters and oversized strings are rejected at the parsing
/// boundary while preserving exact case-sensitive bytes for replay binding.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Nonce(String);

impl Nonce {
    /// Parses a `nonce` parameter value.
    ///
    /// # Error Conditions
    ///
    /// Returns [`NonceError`] when the value is empty, exceeds 512 bytes, or
    /// contains a byte outside `%x21..=%x7E`.
    pub fn parse(value: &str) -> Result<Nonce, NonceError> {
        if value.is_empty() {
            return Err(NonceError::Empty);
        }
        if value.len() > NONCE_MAX_LENGTH {
            return Err(NonceError::TooLong);
        }
        if value.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
            return Err(NonceError::ForbiddenCharacter);
        }
        Ok(Nonce(value.to_owned()))
    }

    /// Returns the exact nonce bytes as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Nonce {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The reason that a `nonce` parameter was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum NonceError {
    /// The value is empty.
    #[error("the nonce is empty")]
    Empty,
    /// The value exceeds 512 bytes.
    #[error("the nonce exceeds 512 bytes")]
    TooLong,
    /// The value contains a byte outside visible ASCII.
    #[error("the nonce contains a character outside visible ASCII")]
    ForbiddenCharacter,
}

/// Internal exclusive representation of parsed `prompt` directives.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum PromptMode {
    /// `prompt=none`, which forbids all interactive prompts.
    None,
    /// Interactive or omitted prompt flags.
    Interactive {
        login: bool,
        consent: bool,
        select_account: bool,
    },
}

impl Default for PromptMode {
    fn default() -> PromptMode {
        PromptMode::Interactive {
            login: false,
            consent: false,
            select_account: false,
        }
    }
}

/// Parsed OpenID Connect `prompt` parameter set.
///
/// # Security invariant
///
/// Enforces OpenID Connect Core 1.0 section 3.1.2.1 at the type level: storing
/// `none` and interactive prompt flags in separate enum variants makes
/// combining `none` with any other prompt directive unrepresentable. Repeated
/// or unknown tokens are handled deterministically by a bounded linear scan.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub struct PromptSet {
    mode: PromptMode,
}

impl PromptSet {
    /// Parses a space-delimited `prompt` parameter value.
    ///
    /// # Error Conditions
    ///
    /// Returns [`PromptError::NoneCombined`] when `none` appears alongside any
    /// other prompt value, or [`PromptError::Malformed`] when empty or
    /// containing non-ASCII control characters.
    pub fn parse(value: &str) -> Result<PromptSet, PromptError> {
        if value.is_empty() || value.len() > 128 {
            return Err(PromptError::Malformed);
        }
        if value.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
            return Err(PromptError::Malformed);
        }
        let mut saw_none = false;
        let mut login = false;
        let mut consent = false;
        let mut select_account = false;
        let mut token_count = 0usize;
        for token in value.split(' ') {
            if token.is_empty() {
                return Err(PromptError::Malformed);
            }
            token_count += 1;
            match token {
                "none" => saw_none = true,
                "login" => login = true,
                "consent" => consent = true,
                "select_account" => select_account = true,
                _ => {
                    // OpenID Connect Core 1.0 section 3.1.2.1 permits ignoring
                    // unrecognized prompt values, except when combined with
                    // `none`.
                }
            }
        }
        if saw_none {
            if token_count > 1 {
                return Err(PromptError::NoneCombined);
            }
            return Ok(PromptSet {
                mode: PromptMode::None,
            });
        }
        Ok(PromptSet {
            mode: PromptMode::Interactive {
                login,
                consent,
                select_account,
            },
        })
    }

    /// Reports whether `prompt` equals `none`.
    #[must_use]
    pub const fn is_none(self) -> bool {
        matches!(self.mode, PromptMode::None)
    }

    /// Reports whether no recognized `prompt` directive is set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        matches!(
            self.mode,
            PromptMode::Interactive {
                login: false,
                consent: false,
                select_account: false,
            }
        )
    }

    /// Reports whether `prompt` contains `login`.
    #[must_use]
    pub const fn has_login(self) -> bool {
        matches!(self.mode, PromptMode::Interactive { login: true, .. })
    }

    /// Reports whether `prompt` contains `consent`.
    #[must_use]
    pub const fn has_consent(self) -> bool {
        matches!(self.mode, PromptMode::Interactive { consent: true, .. })
    }

    /// Reports whether `prompt` contains `select_account`.
    #[must_use]
    pub const fn has_select_account(self) -> bool {
        matches!(
            self.mode,
            PromptMode::Interactive {
                select_account: true,
                ..
            }
        )
    }

    /// Formats the canonical space-delimited wire representation of this prompt
    /// set, or returns `None` when no prompt directive is set.
    ///
    /// # Security invariant
    ///
    /// Every emitted string parses back to an identical [`PromptSet`] through
    /// [`PromptSet::parse`], preserving the `none` exclusivity rule across
    /// storage adapters.
    #[must_use]
    pub fn to_wire_string(self) -> Option<String> {
        match self.mode {
            PromptMode::None => Some(String::from("none")),
            PromptMode::Interactive {
                login,
                consent,
                select_account,
            } => {
                let mut parts = Vec::with_capacity(3);
                if login {
                    parts.push("login");
                }
                if consent {
                    parts.push("consent");
                }
                if select_account {
                    parts.push("select_account");
                }
                if parts.is_empty() {
                    None
                } else {
                    Some(parts.join(" "))
                }
            }
        }
    }
}

/// The reason that a `prompt` parameter was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum PromptError {
    /// `none` was combined with another prompt value.
    #[error("prompt=none cannot be combined with any other prompt value")]
    NoneCombined,
    /// The parameter was empty, overlong, or malformed.
    #[error("the prompt parameter is malformed")]
    Malformed,
}

/// Maximum authentication age in seconds (OpenID Connect Core 1.0 section
/// 3.1.2.1).
///
/// # Security invariant
///
/// Accepts only non-negative ASCII base-10 integers up to one year, preventing
/// negative ages, sign prefixes, or arithmetic overflow when comparing against
/// session authentication timestamps.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct MaxAge(u64);

impl MaxAge {
    /// Parses a `max_age` parameter value in whole seconds.
    ///
    /// # Error Conditions
    ///
    /// Returns [`MaxAgeError::Invalid`] when the input is empty, carries any
    /// non-digit byte, or exceeds one year (`31_536_000` seconds).
    pub fn parse(value: &str) -> Result<MaxAge, MaxAgeError> {
        if value.is_empty() || value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(MaxAgeError::Invalid);
        }
        let seconds: u64 = value.parse().map_err(|_| MaxAgeError::Invalid)?;
        if seconds > MAX_AGE_CEILING_SECONDS {
            return Err(MaxAgeError::Invalid);
        }
        Ok(MaxAge(seconds))
    }

    /// Returns the maximum age in whole seconds.
    #[must_use]
    pub const fn as_seconds(self) -> u64 {
        self.0
    }

    /// Returns the maximum age in milliseconds.
    #[must_use]
    pub const fn as_millis(self) -> i64 {
        (self.0 as i64) * 1_000
    }
}

/// The reason that a `max_age` parameter was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum MaxAgeError {
    /// The value is not a bounded non-negative integer of seconds.
    #[error("the max_age parameter is not a valid non-negative integer")]
    Invalid,
}

/// The one proof-key code challenge method that this build accepts.
///
/// RFC 7636 section 4.2 defines `S256` and `plain`. This server refuses `plain`,
/// because that transformation sends the verifier in the authorization request
/// and gives up the protection that PKCE exists to provide. The authorization
/// endpoint enforces this value and the metadata document publishes it, and both
/// read this constant, so the method that a client reads and the method that the
/// endpoint requires cannot disagree.
pub const CODE_CHALLENGE_METHOD_S256: &str = "S256";

/// The length of an `S256` code challenge, in bytes.
///
/// RFC 7636 section 4.2 defines the challenge as the base64url encoding of a
/// SHA-256 digest without padding, so the value is forty-three characters and
/// no other length can be produced by the derivation that this server accepts.
const S256_CHALLENGE_LENGTH: usize = 43;

/// The identifier of an authenticated session, which is the value that a
/// cookie carries.
///
/// The type is separate from [`SessionHash`], which is the form that a store
/// keeps. The core mints the value through the entropy capability, and no other
/// constructor exists.
///
/// # Security invariant
///
/// The constructor is crate visible, so only the entropy path produces a
/// session identifier and no received string can become one. The value erases
/// itself on drop, so a copied identifier does not outlive the scope that owns
/// it. The [`fmt::Debug`] form writes a fixed placeholder, so a log line or a
/// panic message cannot disclose a value that a browser accepts as a session.
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct SessionId([u8; IDENTIFIER_LENGTH]);

impl SessionId {
    /// Wraps the bytes that the entropy capability minted.
    ///
    /// # Security invariant
    ///
    /// The argument is a fixed-length array, so a short value is
    /// unrepresentable, and the constructor is not reachable outside this
    /// crate.
    pub(crate) const fn new(bytes: [u8; IDENTIFIER_LENGTH]) -> SessionId {
        SessionId(bytes)
    }

    /// Returns the identifier bytes.
    ///
    /// # Security invariant
    ///
    /// The slice is the minted value and not a received one, so a caller that
    /// encodes it places a fresh identifier on the wire.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; IDENTIFIER_LENGTH] {
        &self.0
    }

    /// Encodes the identifier for a cookie value inside a zeroizing buffer.
    ///
    /// # Security invariant
    ///
    /// The encoding is the unpadded URL-safe base64 form wrapped in
    /// [`Zeroizing`] so it erases itself on drop. It carries no character that
    /// a cookie, a header, or a query string escapes, so the value reaches the
    /// browser without a transformation that the server would have to reverse.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(HANDLE_ENCODED_LENGTH));
        URL_SAFE_NO_PAD.encode_string(self.0, &mut out);
        out
    }
}

impl fmt::Debug for SessionId {
    /// Writes a placeholder and never the identifier.
    ///
    /// # Security invariant
    ///
    /// The written text is constant, so a derived `Debug` on a container cannot
    /// disclose a session identifier.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SessionId(<redacted>)")
    }
}

impl Drop for SessionId {
    /// Erases the identifier.
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The length of an encoded parked handle, in bytes.
///
/// The handle is [`IDENTIFIER_LENGTH`] bytes in the unpadded URL-safe base64
/// form, so every minted handle is twenty-two characters and no other length
/// can carry one.
const HANDLE_ENCODED_LENGTH: usize = 22;

/// The handle of a parked authorization request.
///
/// The value is the name that a form field and its correlator cookie
/// double-submit, so a browser can present the request that it parked. The core
/// mints it through the entropy capability, and no other constructor exists.
///
/// # Security invariant
///
/// The constructor is crate visible, so the value is unpredictable and a
/// guessed handle names no request. The handle is a name for a parked request
/// and never a session identifier, so a stolen handle cannot act as an
/// authenticated session. The value erases itself on drop.
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct ParkedHandle([u8; IDENTIFIER_LENGTH]);

impl ParkedHandle {
    /// Wraps the bytes that the entropy capability minted.
    ///
    /// # Security invariant
    ///
    /// The argument is a fixed-length array, so a short value is
    /// unrepresentable, and the constructor is not reachable outside this
    /// crate.
    pub(crate) const fn new(bytes: [u8; IDENTIFIER_LENGTH]) -> ParkedHandle {
        ParkedHandle(bytes)
    }

    /// Parses a handle that a form submitted.
    ///
    /// The value names a parked request, so the browser that received one
    /// presents it to reach the request that it parked. The value is a name and
    /// never a credential: a handle that the server did not mint names no live
    /// request, and the store reports that outcome.
    ///
    /// # Security invariant
    ///
    /// The scan is a bounded decode of a value of one exact length, so a
    /// hostile value cannot cause a length-dependent slowdown and an oversized
    /// value never reaches the decoder. The encoding is canonical, so one
    /// handle has one accepted spelling and a decoded value cannot carry a
    /// non-zero trailing bit that another spelling would ignore. A refused
    /// value produces no handle and carries no copy of the received text.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ParkedHandleError`] when the value is not the twenty-two
    /// character encoding of one minted handle. The reason distinguishes no
    /// case, because every malformed value names no request and the caller
    /// answers one refusal for all of them.
    pub fn parse(value: &str) -> Result<ParkedHandle, ParkedHandleError> {
        let bytes =
            decode_canonical_base64url_secret::<IDENTIFIER_LENGTH, HANDLE_ENCODED_LENGTH>(value)
                .ok_or(ParkedHandleError::Malformed)?;
        Ok(ParkedHandle::new(*bytes))
    }

    /// Returns the handle bytes.
    ///
    /// # Security invariant
    ///
    /// The slice is the minted value and not a received one, so a caller that
    /// encodes it places a fresh handle on the wire.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; IDENTIFIER_LENGTH] {
        &self.0
    }

    /// Reconstructs a handle from stored fixed-length bytes.
    ///
    /// # Security invariant
    ///
    /// Preserves the exact 16-byte handle representation across durable
    /// storage adapters without re-encoding through base64url.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; IDENTIFIER_LENGTH]) -> ParkedHandle {
        ParkedHandle(bytes)
    }

    /// Encodes the handle for a form field and a cookie value.
    ///
    /// # Security invariant
    ///
    /// The encoding is the unpadded URL-safe base64 form, so the value reaches
    /// the browser without a transformation that the server would have to
    /// reverse.
    #[must_use]
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

impl fmt::Display for ParkedHandle {
    /// Writes the encoded handle, which is the value that a form carries.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.encode())
    }
}

/// The reason that a submitted parked handle was refused.
///
/// # Security invariant
///
/// The enum is closed and carries no text, so a rendering layer cannot disclose
/// the received value through the error and cannot separate one malformed value
/// from another. Every value that is not a minted handle names no live request,
/// so one variant states every case.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ParkedHandleError {
    /// The value is not the encoding of one minted handle.
    #[error("the parked handle is not the encoding of one minted handle")]
    Malformed,
}

impl fmt::Debug for ParkedHandle {
    /// Writes a placeholder and never the handle bytes.
    ///
    /// # Security invariant
    ///
    /// Matches the [`Drop`] zeroization invariant by redacting the handle in
    /// debug output so logs and diagnostics cannot disclose active handles.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ParkedHandle(<redacted>)")
    }
}

impl Drop for ParkedHandle {
    /// Erases the handle.
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The value that a client sends in the `state` parameter.
///
/// RFC 6749 section 3.1 defines the parameter as a run of the visible part of
/// ASCII, and section 10.12 requires a value that binds the request to the
/// user-agent's authenticated state. The server stores it and returns it
/// unchanged, and it never interprets it.
///
/// # Security invariant
///
/// The value is stored and echoed byte for byte, so a caller that compares the
/// received state with the parked state compares the bytes that the client
/// sent. The accepted alphabet is printable ASCII (`0x20..=0x7e`), which
/// includes space (`0x20`) and excludes control bytes and non-ASCII bytes. The
/// length is bounded at five hundred and twelve bytes, so a received value
/// cannot grow the parked record without limit.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct ClientState(String);

impl ClientState {
    /// Parses the client state value.
    ///
    /// # Security invariant
    ///
    /// The scan is linear in a bounded value, so a hostile value cannot cause a
    /// length-dependent slowdown. The value is never folded, trimmed, or
    /// decoded, so the text that the server returns equals the text that it
    /// compared.
    ///
    /// # Error Conditions
    ///
    /// Returns [`StateError`] when the value is empty, is longer than five
    /// hundred and twelve bytes, or carries a byte outside printable ASCII
    /// (`0x20..=0x7e`).
    pub fn parse(value: &str) -> Result<ClientState, StateError> {
        if value.is_empty() {
            return Err(StateError::Empty);
        }
        if value.len() > STATE_MAX_LENGTH {
            return Err(StateError::TooLong);
        }
        for byte in value.bytes() {
            if !(0x20..=0x7e).contains(&byte) {
                return Err(StateError::ForbiddenCharacter);
            }
        }
        Ok(ClientState(value.to_owned()))
    }

    /// Returns the value as a string slice.
    ///
    /// # Security invariant
    ///
    /// The slice is the accepted text, so the value that the server returns to
    /// the client equals the value that it parked.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClientState {
    /// Writes the value exactly as it was accepted.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ClientState {
    type Err = StateError;

    /// Parses the client state value, with the rules of [`ClientState::parse`].
    fn from_str(value: &str) -> Result<ClientState, StateError> {
        ClientState::parse(value)
    }
}

/// The reason that a client state value was refused.
///
/// # Security invariant
///
/// Each variant names a structural property of the received value, so a
/// rendering layer cannot disclose the value through the error.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum StateError {
    /// The value is empty.
    #[error("the client state value is empty")]
    Empty,
    /// The value is longer than five hundred and twelve bytes.
    #[error("the client state value is longer than five hundred and twelve bytes")]
    TooLong,
    /// The value carries a byte outside the accepted alphabet.
    #[error("the client state value carries a character outside the accepted alphabet")]
    ForbiddenCharacter,
}

/// The proof key that the client computed for this request.
///
/// RFC 7636 section 4.2 defines the challenge as forty-three to one hundred and
/// twenty-eight characters from the unreserved set. The type holds the `S256`
/// challenge alone, so the `plain` method has no representation and a request
/// that selects it cannot reach a parked request.
///
/// # Security invariant
///
/// The type carries the challenge and never the verifier, so a value that
/// appears in a URL cannot be replayed as the proof of possession. The alphabet
/// excludes every delimiter and every space, so the value cannot break the query
/// that carries it, and the length bound is the one that the specification
/// states.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Challenge(String);

impl Challenge {
    /// Parses an `S256` code challenge.
    ///
    /// # Security invariant
    ///
    /// The scan is linear in a bounded value, so a hostile value cannot cause a
    /// length-dependent slowdown. The value is never decoded, so the challenge
    /// that the token endpoint compares is the text that the client sent.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ChallengeError`] when the value is not exactly forty-three
    /// bytes of the base64url alphabet. A value of another length cannot be
    /// produced by the derivation that this server accepts, so it is refused
    /// here rather than stored and failed at the token endpoint.
    pub fn parse(value: &str) -> Result<Challenge, ChallengeError> {
        if value.len() < S256_CHALLENGE_LENGTH {
            return Err(ChallengeError::TooShort);
        }
        if value.len() > S256_CHALLENGE_LENGTH {
            return Err(ChallengeError::TooLong);
        }
        for byte in value.bytes() {
            if !is_base64url(byte) {
                return Err(ChallengeError::ForbiddenCharacter);
            }
        }
        Ok(Challenge(value.to_owned()))
    }

    /// Returns the challenge as a string slice.
    ///
    /// # Security invariant
    ///
    /// The slice is the accepted text, so the comparison at the token endpoint
    /// uses the challenge that the authorization request carried.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Derives the `S256` code challenge from a proof-key verifier.
    ///
    /// RFC 7636 section 4.2 defines the derivation as
    /// `BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`, and section 4.6
    /// requires the server to apply the method that the authorization request
    /// recorded. The digest comes from `carozo-crypto`, so this crate names no
    /// cryptographic library, and the encoding is the unpadded URL-safe form
    /// that the challenge alphabet carries.
    ///
    /// # Security invariant
    ///
    /// The derivation is the published one and never a substitute, so a
    /// challenge that a client computed with `S256` is reproducible from the
    /// verifier and nothing else. The input is a typed [`CodeVerifier`], so a
    /// received string reaches the digest only after the alphabet and the
    /// length were accepted.
    #[must_use]
    pub fn from_verifier(verifier: &CodeVerifier) -> Challenge {
        Challenge(URL_SAFE_NO_PAD.encode(carozo_crypto::sha256(verifier.as_str().as_bytes())))
    }

    /// Compares two challenges in constant time.
    ///
    /// The token endpoint derives a challenge from the verifier that the client
    /// presents and calls this method with the challenge that the authorization
    /// request parked. RFC 7636 section 4.6 requires the comparison of the
    /// derived value, and a comparison that stops at the first differing byte
    /// would leak the expected value through its timing.
    ///
    /// # Security invariant
    ///
    /// Every byte of both values is read for every input, so the time that the
    /// comparison takes does not depend on the position of the first
    /// difference. Both values are forty-three bytes by construction, so a
    /// length difference never stands in for a content difference.
    #[must_use]
    pub fn matches(&self, candidate: &Challenge) -> bool {
        self.0.as_bytes().ct_eq(candidate.0.as_bytes()).into()
    }
}

impl fmt::Display for Challenge {
    /// Writes the challenge exactly as it was accepted.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Reports whether a byte belongs to the unpadded base64url alphabet that
/// RFC 4648 section 5 defines.
///
/// The alphabet is the one that a digest produces, so a value that carries a
/// dot or a tilde, both of which the unreserved set admits, is refused: no
/// derivation can emit either byte.
const fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// The reason that a code challenge was refused.
///
/// # Security invariant
///
/// Each variant names a structural property of the received value, so a
/// rendering layer cannot disclose the value through the error.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ChallengeError {
    /// The value is shorter than forty-three bytes.
    #[error("the code challenge is shorter than forty-three bytes")]
    TooShort,
    /// The value is longer than forty-three bytes.
    #[error("the code challenge is longer than forty-three bytes")]
    TooLong,
    /// The value carries a byte outside the base64url alphabet.
    #[error("the code challenge carries a character outside the base64url alphabet")]
    ForbiddenCharacter,
}

/// The length range of a proof-key verifier, in bytes, which RFC 7636 section
/// 4.1 states as `43*128unreserved`.
const VERIFIER_MIN_LENGTH: usize = 43;
const VERIFIER_MAX_LENGTH: usize = 128;

/// The proof-key verifier that the client presents at the token endpoint.
///
/// RFC 7636 section 4.1 defines the value as forty-three to one hundred and
/// twenty-eight characters from the unreserved set of RFC 3986 section 2.3. The
/// type holds the verifier and never the challenge, and it renders no material.
///
/// # Security invariant
///
/// The constructor is a linear byte scan of a bounded value, and it is the only
/// path from a received string to a verifier, so a value outside the alphabet
/// or outside the length never reaches the derivation. The value erases itself
/// on drop, and the [`fmt::Debug`] form writes a fixed placeholder, so a log
/// line cannot disclose the proof of possession. The server stores only the
/// challenge that the derivation produces, so a stolen parked request carries
/// nothing that the token endpoint compares.
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct CodeVerifier(String);

impl CodeVerifier {
    /// Parses a proof-key verifier.
    ///
    /// # Security invariant
    ///
    /// The scan touches each byte once and refuses the empty value, a value
    /// shorter than forty-three bytes, a value longer than one hundred and
    /// twenty-eight bytes, and a byte outside the unreserved set, so every
    /// accepted value is one that the derivation defines. A refused value
    /// produces no verifier and carries no copy of the received text.
    ///
    /// # Error Conditions
    ///
    /// Returns [`CodeVerifierError`] when the value is shorter than
    /// forty-three bytes, is longer than one hundred and twenty-eight bytes, or
    /// carries a byte outside the unreserved set.
    pub fn parse(value: &str) -> Result<CodeVerifier, CodeVerifierError> {
        if value.len() < VERIFIER_MIN_LENGTH {
            return Err(CodeVerifierError::TooShort);
        }
        if value.len() > VERIFIER_MAX_LENGTH {
            return Err(CodeVerifierError::TooLong);
        }
        for byte in value.bytes() {
            if !is_unreserved(byte) {
                return Err(CodeVerifierError::ForbiddenCharacter);
            }
        }
        Ok(CodeVerifier(value.to_owned()))
    }

    /// Returns the verifier for the derivation inside this crate.
    ///
    /// # Security invariant
    ///
    /// The accessor is crate visible, so a caller outside this crate cannot
    /// read the proof of possession back out of a parsed value. The text that
    /// it returns is the accepted text, so the derivation hashes exactly the
    /// bytes that the client sent.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CodeVerifier {
    /// Writes a placeholder and never the verifier.
    ///
    /// # Security invariant
    ///
    /// The written text is constant, so a derived `Debug` on a container cannot
    /// disclose the proof of possession.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CodeVerifier(<redacted>)")
    }
}

impl Drop for CodeVerifier {
    /// Erases the verifier.
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Reports whether a byte belongs to the unreserved set of RFC 3986 section
/// 2.3, which RFC 7636 section 4.1 names as the verifier alphabet.
const fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// The reason that a proof-key verifier was refused.
///
/// # Security invariant
///
/// Each variant names a structural property of the received value and carries
/// no text, so a rendering layer cannot disclose the verifier through the
/// error.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum CodeVerifierError {
    /// The value is shorter than forty-three bytes.
    #[error("the code verifier is shorter than forty-three bytes")]
    TooShort,
    /// The value is longer than one hundred and twenty-eight bytes.
    #[error("the code verifier is longer than one hundred and twenty-eight bytes")]
    TooLong,
    /// The value carries a byte outside the unreserved set.
    #[error("the code verifier carries a character outside the unreserved set")]
    ForbiddenCharacter,
}

/// The authentication instant and assurance strength established when a
/// principal authenticates.
///
/// # Security invariant
///
/// Pairs `auth_time` and [`AuthStrength`] into one copyable value so an
/// authenticated step or grant cannot carry an authentication timestamp
/// without its assurance strength, or an assurance strength without the
/// instant that produced it.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct AuthContext {
    auth_time: Timestamp,
    auth_strength: AuthStrength,
}

impl AuthContext {
    /// Creates an authentication context from its instant and strength.
    ///
    /// # Security invariant
    ///
    /// Captures both fields together so downstream steps never invent a
    /// fallback timestamp or downgrade assurance to a default strength.
    #[must_use]
    pub const fn new(auth_time: Timestamp, auth_strength: AuthStrength) -> AuthContext {
        AuthContext {
            auth_time,
            auth_strength,
        }
    }

    /// Returns the instant at which the principal authenticated.
    #[must_use]
    pub const fn auth_time(&self) -> Timestamp {
        self.auth_time
    }

    /// Returns the authentication strength (`acr` and `amr`) established at
    /// sign-in.
    #[must_use]
    pub const fn auth_strength(&self) -> AuthStrength {
        self.auth_strength
    }
}

/// The step that a parked authorization request reached.
///
/// # Security invariant
///
/// The enum is closed, and only [`ParkedStep::AwaitingConsent`] carries a
/// [`PrincipalId`] and [`AuthContext`]. A request at the sign-in step cannot
/// carry a principal or authentication context, and a request at the consent
/// step cannot omit either value, so both invalid combinations are
/// unrepresentable.
#[non_exhaustive]
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub enum ParkedStep {
    /// The browser has not signed in, so the next step is the sign-in form.
    AwaitingSignIn,
    /// The named principal is authenticated, so the next step is the consent
    /// form.
    AwaitingConsent {
        /// The authenticated principal identifier.
        subject: PrincipalId,
        /// The authentication instant and assurance strength established for
        /// this request.
        auth: AuthContext,
    },
}

impl fmt::Display for ParkedStep {
    /// Writes the name of the step.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            ParkedStep::AwaitingSignIn => "awaiting_sign_in",
            ParkedStep::AwaitingConsent { .. } => "awaiting_consent",
        })
    }
}

/// One authorization request that the browser parked.
///
/// The value carries the client, the requested scope set, the proof key
/// challenge, the redirect value that the matcher accepted, the client state,
/// and the step that the request reached (which carries the authenticated
/// principal and authentication context at the consent step). It carries no
/// plaintext session identifier, so it can cross a port without disclosing a
/// session secret.
///
/// # Security invariant
///
/// Every field is a parsed domain value, so the request cannot carry a
/// redirect that the registered set refused and cannot carry a challenge that
/// the specification's alphabet refuses. The value is immutable, so a consent
/// decision cannot widen the scope or the redirect that the request parked, and
/// the step carries the principal and [`AuthContext`] only at
/// [`ParkedStep::AwaitingConsent`], so a consent-step request without an
/// authenticated principal or authentication context is unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParkedRequest {
    client: ClientIdentifier,
    permissions: GrantedPermissions,
    challenge: Challenge,
    redirect: Redirect,
    state: Option<ClientState>,
    nonce: Option<Box<Nonce>>,
    dpop_jkt: Option<Box<JwkThumbprint>>,
    requested_audience: Option<Box<Audience>>,
    required_acr: Option<Acr>,
    step: ParkedStep,
}

impl ParkedRequest {
    /// Creates a parked request at [`ParkedStep::AwaitingSignIn`] from
    /// validated non-empty authorization bounds.
    ///
    /// # Security invariant
    ///
    /// Accepts [`GrantedPermissions`] so zero-authorization parked requests
    /// are unrepresentable, and starts at [`ParkedStep::AwaitingSignIn`] with
    /// no authenticated principal or [`AuthContext`].
    #[must_use]
    pub const fn new(
        client: ClientIdentifier,
        permissions: GrantedPermissions,
        challenge: Challenge,
        redirect: Redirect,
        state: Option<ClientState>,
    ) -> ParkedRequest {
        ParkedRequest {
            client,
            permissions,
            challenge,
            redirect,
            state,
            nonce: None,
            dpop_jkt: None,
            requested_audience: None,
            required_acr: None,
            step: ParkedStep::AwaitingSignIn,
        }
    }

    /// Attaches an optional RFC 9470 minimum [`Acr`] requirement to this
    /// parked request.
    #[must_use]
    pub const fn with_required_acr(mut self, required_acr: Option<Acr>) -> ParkedRequest {
        self.required_acr = required_acr;
        self
    }

    /// Attaches an optional OpenID Connect `nonce` to this parked request.
    #[must_use]
    pub fn with_nonce(mut self, nonce: Option<Nonce>) -> ParkedRequest {
        self.nonce = nonce.map(Box::new);
        self
    }

    /// Attaches an optional DPoP authorization-code JWK thumbprint (`dpop_jkt`)
    /// to this parked request (RFC 9449 section 10).
    #[must_use]
    pub fn with_dpop_jkt(mut self, dpop_jkt: Option<JwkThumbprint>) -> ParkedRequest {
        self.dpop_jkt = dpop_jkt.map(Box::new);
        self
    }

    /// Attaches an optional RFC 8707 narrowed resource indicator audience to
    /// this parked request.
    #[must_use]
    pub fn with_requested_audience(mut self, audience: Option<Audience>) -> ParkedRequest {
        self.requested_audience = audience.map(Box::new);
        self
    }

    /// Returns the requested authorization bounds (`scope` and optional
    /// `authorization_details`).
    #[must_use]
    pub const fn permissions(&self) -> &GrantedPermissions {
        &self.permissions
    }

    /// Returns the optional RFC 9396 `authorization_details` carried by this
    /// parked request.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.permissions.authorization_details()
    }

    /// Returns the optional RFC 9470 minimum [`Acr`] required for admission.
    #[must_use]
    pub const fn required_acr(&self) -> Option<Acr> {
        self.required_acr
    }

    /// Returns the OpenID Connect `nonce` carried by the authorization request,
    /// when present.
    #[must_use]
    pub fn nonce(&self) -> Option<&Nonce> {
        self.nonce.as_deref()
    }

    /// Returns the optional DPoP JWK thumbprint bound to this authorization
    /// request (RFC 9449 section 10).
    #[must_use]
    pub fn dpop_jkt(&self) -> Option<&JwkThumbprint> {
        self.dpop_jkt.as_deref()
    }

    /// Returns the optional RFC 8707 narrowed resource indicator audience
    /// requested at authorization time.
    #[must_use]
    pub fn requested_audience(&self) -> Option<&Audience> {
        self.requested_audience.as_deref()
    }

    /// Returns the recorded [`AuthContext`] when the request is at
    /// [`ParkedStep::AwaitingConsent`], and `None` at
    /// [`ParkedStep::AwaitingSignIn`].
    #[must_use]
    pub const fn auth_context(&self) -> Option<AuthContext> {
        match &self.step {
            ParkedStep::AwaitingSignIn => None,
            ParkedStep::AwaitingConsent { auth, .. } => Some(*auth),
        }
    }

    /// Returns the recorded authentication instant (`auth_time`) when the
    /// request is at [`ParkedStep::AwaitingConsent`].
    #[must_use]
    pub const fn auth_time(&self) -> Option<Timestamp> {
        match &self.step {
            ParkedStep::AwaitingSignIn => None,
            ParkedStep::AwaitingConsent { auth, .. } => Some(auth.auth_time()),
        }
    }

    /// Returns the recorded authentication strength (`acr` and `amr`) when the
    /// request is at [`ParkedStep::AwaitingConsent`].
    #[must_use]
    pub const fn auth_strength(&self) -> Option<AuthStrength> {
        match &self.step {
            ParkedStep::AwaitingSignIn => None,
            ParkedStep::AwaitingConsent { auth, .. } => Some(auth.auth_strength()),
        }
    }

    /// Returns the client that asked.
    ///
    /// # Security invariant
    ///
    /// The value is the resolved client identifier that passed validation, so
    /// a grant that the request produces names that client and no other.
    #[must_use]
    pub fn client(&self) -> &ClientIdentifier {
        &self.client
    }

    /// Returns the requested scope set.
    ///
    /// # Security invariant
    ///
    /// The set is the one that the request asked for, so a consent decision
    /// cannot grant a wider set than the request named.
    #[must_use]
    pub const fn scopes(&self) -> &Scope {
        self.permissions.scopes()
    }

    /// Returns the proof key challenge.
    ///
    /// # Security invariant
    ///
    /// The challenge is the one that the request carried, so the token endpoint
    /// compares the verifier against the challenge that this request parked.
    #[must_use]
    pub fn challenge(&self) -> &Challenge {
        &self.challenge
    }

    /// Returns the redirect value that the matcher accepted.
    ///
    /// # Security invariant
    ///
    /// The value passed the registered matcher, so a response built from it
    /// cannot reach an unregistered host.
    #[must_use]
    pub fn redirect(&self) -> &Redirect {
        &self.redirect
    }

    /// Returns the client state value, when the request carried one.
    ///
    /// # Security invariant
    ///
    /// The value is the one that the request carried, so a response that
    /// returns it cannot invent a state that the client did not send.
    #[must_use]
    pub fn state(&self) -> Option<&ClientState> {
        self.state.as_ref()
    }

    /// Returns the step that the request reached.
    ///
    /// # Security invariant
    ///
    /// The value is the step that the last transition stored, so a handler that
    /// reads it cannot skip the sign-in step.
    #[must_use]
    pub const fn step(&self) -> &ParkedStep {
        &self.step
    }

    /// Returns the authenticated principal when the request is at
    /// [`ParkedStep::AwaitingConsent`], and `None` at
    /// [`ParkedStep::AwaitingSignIn`].
    ///
    /// # Security invariant
    ///
    /// The principal is stored inside [`ParkedStep::AwaitingConsent`], so the
    /// step and the subject can never disagree.
    #[must_use]
    pub fn subject(&self) -> Option<&PrincipalId> {
        match &self.step {
            ParkedStep::AwaitingSignIn => None,
            ParkedStep::AwaitingConsent { subject, .. } => Some(subject),
        }
    }

    /// Records the authenticated subject and [`AuthContext`], advancing the
    /// request to [`ParkedStep::AwaitingConsent`].
    ///
    /// Every other field survives unchanged, so the consent step cannot widen
    /// the scope, the redirect, the client, or the challenge that the
    /// authorization request parked.
    ///
    /// # Security invariant
    ///
    /// The arguments are the principal and authentication context that sign-in
    /// or session resumption established. The produced request is at
    /// [`ParkedStep::AwaitingConsent`] carrying both values together.
    #[must_use]
    pub fn awaiting_consent(&self, subject: PrincipalId, auth: AuthContext) -> ParkedRequest {
        ParkedRequest {
            client: self.client.clone(),
            permissions: self.permissions.clone(),
            challenge: self.challenge.clone(),
            redirect: self.redirect.clone(),
            state: self.state.clone(),
            nonce: self.nonce.clone(),
            dpop_jkt: self.dpop_jkt.clone(),
            requested_audience: self.requested_audience.clone(),
            required_acr: self.required_acr,
            step: ParkedStep::AwaitingConsent { subject, auth },
        }
    }
}

/// One authenticated interaction at the issuer.
///
/// The value carries the digest of the identifier, the principal, the instant
/// that the session began, the instant that it expires, and the
/// [`AuthStrength`] established at sign-in. It carries the digest and never the
/// identifier, so the value that crosses a port is not the value that a cookie
/// carries.
///
/// # Security invariant
///
/// The value holds a [`SessionHash`] and no plaintext identifier, so a party
/// that reads it holds nothing that a browser accepts. The expiry is a
/// [`Timestamp`], so a caller cannot compare it against a duration by mistake.
/// Disabling a principal ends the session, and that rule is a property of the
/// directory and not of this value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    hash: SessionHash,
    principal: PrincipalId,
    issued_at: Timestamp,
    expires_at: Timestamp,
    auth_strength: AuthStrength,
}

impl Session {
    /// Creates a session from its stored digest, its principal, and its two
    /// instants, defaulting authentication strength to
    /// [`AuthStrength::password_only`].
    ///
    /// # Security invariant
    ///
    /// The identifier is absent, so the value cannot be presented as a cookie.
    /// The constructor performs no arithmetic, so an expiry that does not
    /// follow the issue instant stays visible to [`Session::is_live_at`] rather
    /// than being computed into a value that hides it.
    #[must_use]
    pub const fn new(
        hash: SessionHash,
        principal: PrincipalId,
        issued_at: Timestamp,
        expires_at: Timestamp,
    ) -> Session {
        Session {
            hash,
            principal,
            issued_at,
            expires_at,
            auth_strength: AuthStrength::password_only(),
        }
    }

    /// Attaches the [`AuthStrength`] established when this session was created.
    #[must_use]
    pub const fn with_auth_strength(mut self, auth_strength: AuthStrength) -> Session {
        self.auth_strength = auth_strength;
        self
    }

    /// Returns the [`AuthStrength`] established when this session was created.
    #[must_use]
    pub const fn auth_strength(&self) -> AuthStrength {
        self.auth_strength
    }

    /// Returns the stored digest.
    ///
    /// # Security invariant
    ///
    /// The value is the digest, so a caller that hands it to a port hands over
    /// the value that cannot be presented.
    #[must_use]
    pub const fn hash(&self) -> SessionHash {
        self.hash
    }

    /// Returns the principal that the session authenticates.
    ///
    /// # Security invariant
    ///
    /// The value is the principal that signed in, so a grant that the session
    /// produces names that principal and no other.
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Returns the instant that the session began.
    ///
    /// # Security invariant
    ///
    /// The value is the stored instant, so an audit record cannot disagree with
    /// the moment that the decision used.
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.issued_at
    }

    /// Returns the instant that the session expires.
    ///
    /// # Security invariant
    ///
    /// The value bounds the session, so a caller cannot extend it without the
    /// transition that stores a later expiry.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    /// Reports whether the session is live at an instant.
    ///
    /// # Security invariant
    ///
    /// The session is live strictly before its expiry, so a session and an
    /// authorization code that expire at the same instant are both refused at
    /// that instant.
    #[must_use]
    pub const fn is_live_at(&self, now: Timestamp) -> bool {
        now.as_millis() < self.expires_at.as_millis()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::DIGEST_LENGTH;
    use crate::time::Lifetime;
    use proptest::prelude::*;

    fn challenge_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            proptest::sample::select(b"abcXYZ019-_".as_slice()),
            S256_CHALLENGE_LENGTH..=S256_CHALLENGE_LENGTH,
        )
        .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    fn state_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(0x20u8..=0x7e, 1..=STATE_MAX_LENGTH)
            .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    fn hash(byte: u8) -> SessionHash {
        SessionHash::from_bytes([byte; DIGEST_LENGTH])
    }

    proptest! {
        // Every value in the base64url alphabet of the stated length parses,
        // and the challenge keeps its own text.
        #[test]
        fn the_challenge_alphabet_round_trips(value in challenge_strategy()) {
            let challenge = Challenge::parse(&value).expect("the value is in the unreserved set");
            prop_assert_eq!(challenge.as_str(), value.as_str());
            prop_assert_eq!(challenge.to_string(), value);
        }

        // A value outside the base64url alphabet or outside the length is
        // refused.
        #[test]
        fn a_challenge_outside_the_alphabet_is_refused(
            value in challenge_strategy(),
            outsider in 0u8..=0xff,
        ) {
            prop_assume!(!(outsider.is_ascii() && is_base64url(outsider)));
            let text = format!("{value}{}", char::from(outsider));
            prop_assert!(Challenge::parse(&text).is_err());
        }

        // The state value keeps every printable byte, including the space, and
        // it is never folded.
        #[test]
        fn the_state_value_round_trips(value in state_strategy()) {
            let state = ClientState::parse(&value).expect("the value is printable ASCII");
            prop_assert_eq!(state.as_str(), value.as_str());
            prop_assert_eq!(state.to_string(), value);
        }
    }

    #[test]
    fn a_challenge_outside_the_length_bounds_is_refused() {
        assert_eq!(Challenge::parse(""), Err(ChallengeError::TooShort));
        let short = "a".repeat(S256_CHALLENGE_LENGTH - 1);
        assert_eq!(Challenge::parse(&short), Err(ChallengeError::TooShort));
        let long = "a".repeat(S256_CHALLENGE_LENGTH + 1);
        assert_eq!(Challenge::parse(&long), Err(ChallengeError::TooLong));
        let exact = "a".repeat(S256_CHALLENGE_LENGTH);
        assert!(Challenge::parse(&exact).is_ok());
        // A dot and a tilde are unreserved and are still refused, because the
        // digest that produces a challenge never emits either byte.
        let dotted = format!("{}.", "a".repeat(S256_CHALLENGE_LENGTH - 1));
        assert_eq!(
            Challenge::parse(&dotted),
            Err(ChallengeError::ForbiddenCharacter)
        );
    }

    #[test]
    fn a_state_value_outside_the_alphabet_is_refused() {
        assert_eq!(ClientState::parse(""), Err(StateError::Empty));
        assert_eq!(
            ClientState::parse("line\nbreak"),
            Err(StateError::ForbiddenCharacter)
        );
        let long = "a".repeat(STATE_MAX_LENGTH + 1);
        assert_eq!(ClientState::parse(&long), Err(StateError::TooLong));
    }

    #[test]
    fn pkce_derives_the_rfc_7636_appendix_b_challenge() {
        // RFC 7636 appendix B prints this verifier and the challenge that the
        // S256 derivation produces for it. The comparison that the token
        // endpoint applies lands with the code exchange, so this test proves the
        // derivation alone and the constant-time comparison it calls.
        let verifier = CodeVerifier::parse("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
            .expect("the published verifier");
        let challenge = Challenge::from_verifier(&verifier);
        assert_eq!(
            challenge.as_str(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "the derivation is the published one"
        );
        assert!(
            Challenge::parse(challenge.as_str()).is_ok(),
            "the derived value is in the challenge alphabet"
        );
        assert!(challenge.matches(&Challenge::from_verifier(&verifier)));

        // A modified verifier produces another challenge, so the derivation
        // reads the whole value and not a prefix.
        let modified = CodeVerifier::parse("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXj")
            .expect("a verifier in the alphabet");
        assert_ne!(Challenge::from_verifier(&modified), challenge);
        assert!(!challenge.matches(&Challenge::from_verifier(&modified)));
    }

    #[test]
    fn a_verifier_outside_the_rfc_7636_range_is_refused() {
        assert_eq!(CodeVerifier::parse(""), Err(CodeVerifierError::TooShort));
        assert_eq!(
            CodeVerifier::parse(&"a".repeat(VERIFIER_MIN_LENGTH - 1)),
            Err(CodeVerifierError::TooShort)
        );
        assert_eq!(
            CodeVerifier::parse(&"a".repeat(VERIFIER_MAX_LENGTH + 1)),
            Err(CodeVerifierError::TooLong)
        );
        assert!(CodeVerifier::parse(&"a".repeat(VERIFIER_MAX_LENGTH)).is_ok());
        for value in [
            "a".repeat(VERIFIER_MIN_LENGTH - 1) + "!",
            "a".repeat(VERIFIER_MIN_LENGTH - 1) + "+",
            "a".repeat(VERIFIER_MIN_LENGTH - 1) + "é",
        ] {
            assert_eq!(
                CodeVerifier::parse(&value),
                Err(CodeVerifierError::ForbiddenCharacter),
                "{value}"
            );
        }
        assert_eq!(
            format!(
                "{:?}",
                CodeVerifier::parse(&"a".repeat(VERIFIER_MIN_LENGTH)).expect("a verifier")
            ),
            "CodeVerifier(<redacted>)"
        );
    }

    #[test]
    fn a_parked_request_survives_a_step_change() {
        let redirects = crate::redirect::RegisteredRedirects::new(
            crate::client::ClientType::Native,
            &["http://127.0.0.1:5173/cb"],
        )
        .expect("a loopback redirect");
        let redirect = redirects
            .matches("http://127.0.0.1:61023/cb")
            .expect("the port does not participate");
        let request = ParkedRequest::new(
            ClientIdentifier::parse_protocol("sample-app").expect("a valid identifier"),
            GrantedPermissions::from_scope(Scope::parse("example:read").expect("a valid scope"))
                .expect("non-empty scope"),
            Challenge::parse(&"a".repeat(S256_CHALLENGE_LENGTH)).expect("a valid challenge"),
            redirect,
            Some(ClientState::parse("opaque-state").expect("a valid state")),
        );
        assert_eq!(request.step(), &ParkedStep::AwaitingSignIn);
        assert_eq!(request.subject(), None);

        // Advancing to consent records the principal and authentication context
        // in the step variant itself.
        let subject = PrincipalId::parse("demo").expect("a valid identifier");
        let auth = AuthContext::new(
            Timestamp::from_millis(1_700_000_000_000),
            AuthStrength::password_and_totp(),
        );
        let signed_in = request.awaiting_consent(subject.clone(), auth);
        assert_eq!(
            signed_in.step(),
            &ParkedStep::AwaitingConsent {
                subject: subject.clone(),
                auth,
            }
        );
        assert_eq!(signed_in.auth_context(), Some(auth));
        assert_eq!(signed_in.auth_time(), Some(auth.auth_time()));
        assert_eq!(signed_in.auth_strength(), Some(auth.auth_strength()));
        assert_eq!(signed_in.subject(), Some(&subject));
        assert_eq!(signed_in.client(), request.client());
        assert_eq!(signed_in.scopes(), request.scopes());
        assert_eq!(signed_in.challenge(), request.challenge());
        assert_eq!(signed_in.redirect(), request.redirect());
        assert_eq!(signed_in.state(), request.state());
    }

    #[test]
    fn a_session_is_live_before_its_expiry_alone() {
        let session = Session::new(
            hash(1),
            PrincipalId::parse("demo").expect("a valid identifier"),
            Timestamp::from_millis(1_000),
            Timestamp::from_millis(2_000),
        );
        assert!(session.is_live_at(Timestamp::from_millis(1_999)));
        assert!(!session.is_live_at(Timestamp::from_millis(2_000)));
        assert_eq!(session.hash(), hash(1));
        assert_eq!(session.principal().as_str(), "demo");
        assert_eq!(
            session.expires_at(),
            session
                .issued_at()
                .checked_add(Lifetime::from_millis(1_000))
                .expect("in range")
        );
    }

    #[test]
    fn a_session_identifier_renders_no_material() {
        let id = SessionId::new([3u8; IDENTIFIER_LENGTH]);
        assert_eq!(format!("{id:?}"), "SessionId(<redacted>)");
        assert_eq!(id.as_bytes(), &[3u8; IDENTIFIER_LENGTH]);
        let encoded = id.encode();
        assert_eq!(encoded.len(), 22);
        assert!(!encoded.contains('='));
    }

    #[test]
    fn a_parked_handle_renders_its_encoded_form() {
        let handle = ParkedHandle::new([4u8; IDENTIFIER_LENGTH]);
        assert_eq!(handle.encode(), handle.to_string());
        assert_eq!(handle.encode().len(), 22);
        assert_eq!(format!("{handle:?}"), "ParkedHandle(<redacted>)");
    }

    #[test]
    fn a_submitted_handle_round_trips_through_its_encoding() {
        let minted = ParkedHandle::new([5u8; IDENTIFIER_LENGTH]);
        let received = minted.encode();
        let parsed = ParkedHandle::parse(&received).expect("the minted value is accepted");
        assert_eq!(parsed, minted);
        assert_eq!(parsed.encode(), received);
    }

    #[test]
    fn a_value_that_is_not_a_minted_handle_is_refused() {
        let minted = ParkedHandle::new([6u8; IDENTIFIER_LENGTH]).encode();
        let cases = [
            String::new(),
            minted[..HANDLE_ENCODED_LENGTH - 1].to_owned(),
            format!("{minted}A"),
            format!("{minted}="),
            "!".repeat(HANDLE_ENCODED_LENGTH),
            "a".repeat(HANDLE_ENCODED_LENGTH + 1),
        ];
        for value in cases {
            assert_eq!(
                ParkedHandle::parse(&value),
                Err(ParkedHandleError::Malformed),
                "{value:?} names no minted handle"
            );
        }
        // The last character of a sixteen-byte value carries two significant
        // bits and four zero bits, so a value whose final character sets one of
        // the zero bits is not the canonical spelling of any handle.
        let non_canonical = format!("{}{}", &minted[..HANDLE_ENCODED_LENGTH - 1], "E");
        assert_eq!(
            ParkedHandle::parse(&non_canonical),
            Err(ParkedHandleError::Malformed),
            "the encoding is canonical"
        );
    }

    #[test]
    fn nonce_prompt_and_max_age_enforce_oidc_core_rules() {
        let nonce = Nonce::parse("n-0S6_WzA2Mj").expect("valid nonce");
        assert_eq!(nonce.as_str(), "n-0S6_WzA2Mj");
        assert_eq!(Nonce::parse(""), Err(NonceError::Empty));
        assert_eq!(
            Nonce::parse("bad space"),
            Err(NonceError::ForbiddenCharacter)
        );

        assert!(PromptSet::default().is_empty());
        assert!(!PromptSet::default().is_none());

        let none = PromptSet::parse("none").expect("valid prompt=none");
        assert!(none.is_none());
        assert!(!none.is_empty());
        assert!(!none.has_login());
        assert_eq!(
            PromptSet::parse("none login"),
            Err(PromptError::NoneCombined)
        );
        assert_eq!(
            PromptSet::parse("login none"),
            Err(PromptError::NoneCombined)
        );
        let login_consent = PromptSet::parse("login consent unknown_future").expect("valid");
        assert!(login_consent.has_login());
        assert!(login_consent.has_consent());
        assert!(!login_consent.is_none());
        assert!(!login_consent.is_empty());

        assert_eq!(MaxAge::parse("0").unwrap().as_seconds(), 0);
        assert_eq!(MaxAge::parse("300").unwrap().as_millis(), 300_000);
        assert_eq!(MaxAge::parse("-1"), Err(MaxAgeError::Invalid));
        assert_eq!(MaxAge::parse("+10"), Err(MaxAgeError::Invalid));
        assert_eq!(MaxAge::parse("999999999"), Err(MaxAgeError::Invalid));
    }
}
