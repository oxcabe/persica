//! The entropy capability and the domain secret and identifier types that it
//! mints.

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::digest::{decode_canonical_base64url, decode_canonical_base64url_secret};
use crate::fault::Unavailable;
use crate::grant::GrantId;
use crate::mfa::{
    ChallengeId, RECOVERY_CODE_COUNT, RecoveryCode, TotpHash, TotpSecret, WebAuthnChallenge,
};
use crate::par::{PAR_HANDLE_BYTES, ParRequestUri};
use crate::port::RandomSource;
use crate::session::{ParkedHandle, SessionId};

/// The length of one minted identifier, in bytes.
///
/// The length is one hundred and twenty-eight bits, which is the bound that
/// makes a guess impractical and the size that an identifier occupies in a
/// stored key.
pub const IDENTIFIER_LENGTH: usize = 16;

/// The length of one authorization code, in bytes.
///
/// The length is two hundred and fifty-six bits, which is the size of the
/// secret that an attacker must guess before the code expires. It matches the
/// digest length, because the store keeps the digest of the code.
pub const AUTHORIZATION_CODE_LENGTH: usize = 32;

/// The length of an encoded authorization code, in bytes.
///
/// The code is [`AUTHORIZATION_CODE_LENGTH`] bytes in the unpadded URL-safe
/// base64 form, so every minted code is forty-three characters and no other
/// length can carry one.
const CODE_ENCODED_LENGTH: usize = 43;

/// The length of one minted refresh token, in bytes.
///
/// The length is two hundred and fifty-six bits, matching the authorization
/// code entropy floor so an attacker cannot guess an active refresh token.
pub const REFRESH_TOKEN_LENGTH: usize = 32;

/// The length of an encoded refresh token, in bytes.
///
/// A refresh token is [`REFRESH_TOKEN_LENGTH`] bytes in unpadded URL-safe
/// base64, which always encodes to forty-three characters.
const REFRESH_TOKEN_ENCODED_LENGTH: usize = 43;

/// The length of an encoded 128-bit identifier or CSRF token, in bytes.
///
/// Sixteen bytes in unpadded URL-safe base64 always encode to twenty-two
/// characters.
const IDENTIFIER_ENCODED_LENGTH: usize = 22;

/// A refresh token issued to a client and rotated on every refresh exchange.
///
/// The type is minted only by [`Entropy::refresh_token`] or parsed from a
/// canonical wire value at the token, revocation, or introspection boundary.
///
/// # Security invariant
///
/// The value carries two hundred and fifty-six bits of entropy, erases itself
/// on drop, renders a fixed placeholder in [`fmt::Debug`], and implements no
/// [`fmt::Display`] so callers must explicitly choose [`RefreshToken::encode`]
/// only when writing a token response. Stores keep only a domain-separated
/// digest ([`crate::TokenHash`]).
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct RefreshToken([u8; REFRESH_TOKEN_LENGTH]);

impl RefreshToken {
    /// Wraps the bytes that the entropy capability minted.
    ///
    /// # Security invariant
    ///
    /// The constructor is crate visible and takes a fixed-length array, so no
    /// caller outside this crate can fabricate a refresh token.
    pub(crate) const fn new(bytes: [u8; REFRESH_TOKEN_LENGTH]) -> RefreshToken {
        RefreshToken(bytes)
    }

    /// Parses a refresh token presented by a client.
    ///
    /// # Security invariant
    ///
    /// The length check runs before decoding so oversized input never reaches
    /// the decoder. Canonical base64url re-encoding is enforced so one secret
    /// has exactly one accepted wire spelling. Temporary decoded buffers are
    /// zeroized before returning, and refused values carry no received text.
    ///
    /// # Error Conditions
    ///
    /// Returns [`RefreshTokenError::Malformed`] when the value is not the
    /// canonical forty-three character unpadded base64url encoding of thirty-two
    /// bytes.
    pub fn parse(value: &str) -> Result<RefreshToken, RefreshTokenError> {
        let bytes = decode_canonical_base64url_secret::<
            REFRESH_TOKEN_LENGTH,
            REFRESH_TOKEN_ENCODED_LENGTH,
        >(value)
        .ok_or(RefreshTokenError::Malformed)?;
        Ok(RefreshToken::new(*bytes))
    }

    /// Returns the raw refresh token bytes.
    ///
    /// # Security invariant
    ///
    /// Callers use this slice solely to derive a one-way [`crate::TokenHash`]
    /// and never write it to storage or logs.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; REFRESH_TOKEN_LENGTH] {
        &self.0
    }

    /// Encodes the refresh token as canonical unpadded URL-safe base64 inside
    /// a zeroizing buffer.
    ///
    /// # Security invariant
    ///
    /// Wraps the encoded token in [`Zeroizing`] so it erases itself on drop.
    /// The caller writes the returned string only to the token response body
    /// and never to logs, cookies, or URLs.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(REFRESH_TOKEN_ENCODED_LENGTH));
        URL_SAFE_NO_PAD.encode_string(self.0, &mut out);
        out
    }
}

impl fmt::Debug for RefreshToken {
    /// Writes a placeholder and never the token.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RefreshToken(<redacted>)")
    }
}

impl Drop for RefreshToken {
    /// Erases the refresh token bytes.
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The reason that a presented refresh token was refused.
///
/// # Security invariant
///
/// The enum carries no received text and collapses all malformed shapes into
/// one variant so denials cannot leak structural detail.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum RefreshTokenError {
    /// The value is not the canonical encoding of one minted refresh token.
    #[error("the refresh token is not the encoding of one minted refresh token")]
    Malformed,
}

/// The unique identifier (`jti`) of one issued access token.
///
/// Unlike a refresh token or authorization code, a token identifier is a public
/// claim carried inside a signed access token and recorded in audit trails or
/// introspection responses.
///
/// # Security invariant
///
/// Fresh token identifiers are minted only through [`Entropy::token_id`] with
/// one hundred and twenty-eight bits of entropy so two access tokens issued
/// from the same grant never share a `jti`. Because it is a public identifier
/// rather than a bearer secret, the type derives [`Copy`]. Stored records key
/// by a domain-separated digest of this identifier.
#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub struct TokenId([u8; IDENTIFIER_LENGTH]);

impl TokenId {
    /// Wraps the bytes that the entropy capability minted.
    pub(crate) const fn new(bytes: [u8; IDENTIFIER_LENGTH]) -> TokenId {
        TokenId(bytes)
    }

    /// Reconstructs a token identifier from fixed-length stored bytes.
    ///
    /// # Security invariant
    ///
    /// The fixed array length makes truncated identifiers unrepresentable.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; IDENTIFIER_LENGTH]) -> TokenId {
        TokenId(bytes)
    }

    /// Parses a token identifier from its canonical unpadded base64url form.
    ///
    /// # Security invariant
    ///
    /// The length check runs before decoding and canonical re-encoding is
    /// verified so non-canonical spellings cannot bypass lookup.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TokenIdError::Malformed`] when the value is not a canonical
    /// twenty-two character unpadded base64url encoding of sixteen bytes.
    pub fn parse(value: &str) -> Result<TokenId, TokenIdError> {
        let bytes =
            decode_canonical_base64url::<IDENTIFIER_LENGTH, IDENTIFIER_ENCODED_LENGTH>(value)
                .ok_or(TokenIdError::Malformed)?;
        Ok(TokenId::new(bytes))
    }

    /// Returns the identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; IDENTIFIER_LENGTH] {
        &self.0
    }

    /// Encodes the identifier as canonical unpadded URL-safe base64.
    #[must_use]
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

impl fmt::Display for TokenId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.encode())
    }
}

impl fmt::Debug for TokenId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "TokenId({})", self.encode())
    }
}

/// The reason that a token identifier (`jti`) failed parsing.
///
/// # Security invariant
///
/// Carries no received input text.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum TokenIdError {
    /// The value is not the canonical encoding of one minted token identifier.
    #[error("the token identifier is not the encoding of one minted identifier")]
    Malformed,
}

/// An authorization code, which the browser receives in the redirect and the
/// client redeems at the token endpoint.
///
/// The type is minted by [`Entropy`] and by nothing else, and its constructor
/// is crate visible.
///
/// # Security invariant
///
/// The constructor is not reachable outside this crate, so the core cannot
/// fabricate a code and the entropy capability is the only path that produces
/// one. The value erases itself on drop, and its [`fmt::Debug`] form writes a
/// fixed placeholder, so a log line cannot disclose a code. The encoded form is
/// the value that the redirect carries, and the store keeps only its digest.
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct AuthorizationCode([u8; AUTHORIZATION_CODE_LENGTH]);

impl AuthorizationCode {
    /// Wraps the bytes that the entropy capability minted.
    ///
    /// # Security invariant
    ///
    /// The argument is a fixed-length array and the constructor is not
    /// reachable outside this crate, so a received string cannot become a code.
    pub(crate) const fn new(bytes: [u8; AUTHORIZATION_CODE_LENGTH]) -> AuthorizationCode {
        AuthorizationCode(bytes)
    }

    /// Parses a code that the client presented at the token endpoint.
    ///
    /// The value is the encoded form that the redirect carried, so the client
    /// returns the text that this server issued and the token endpoint hashes
    /// the bytes that the consent decision hashed.
    ///
    /// # Security invariant
    ///
    /// The scan is a bounded decode of a value of one exact length, so a
    /// hostile value cannot cause a length-dependent slowdown and an oversized
    /// value never reaches the decoder. The encoding is canonical, so one code
    /// has one accepted spelling and a decoded value cannot carry a non-zero
    /// trailing bit that another spelling would ignore. A refused value
    /// produces no code and carries no copy of the received text.
    ///
    /// # Error Conditions
    ///
    /// Returns [`CodeError::Malformed`] when the value is not the forty-three
    /// character encoding of one minted code. The reason distinguishes no case,
    /// because every malformed value names no grant and the token endpoint
    /// answers one denial for all of them.
    pub fn parse(value: &str) -> Result<AuthorizationCode, CodeError> {
        let bytes = decode_canonical_base64url_secret::<
            AUTHORIZATION_CODE_LENGTH,
            CODE_ENCODED_LENGTH,
        >(value)
        .ok_or(CodeError::Malformed)?;
        Ok(AuthorizationCode::new(*bytes))
    }

    /// Returns the bytes.
    ///
    /// # Security invariant
    ///
    /// The slice is the minted value, so a caller that hashes it hashes a fresh
    /// code.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; AUTHORIZATION_CODE_LENGTH] {
        &self.0
    }

    /// Encodes the code for the redirect inside a zeroizing buffer.
    ///
    /// # Security invariant
    ///
    /// The encoding is the unpadded URL-safe base64 form wrapped in
    /// [`Zeroizing`] so it erases itself on drop. The code carries no character
    /// that a query string escapes, and the server reverses no transformation
    /// before it compares the digest.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(CODE_ENCODED_LENGTH));
        URL_SAFE_NO_PAD.encode_string(self.0, &mut out);
        out
    }
}

impl fmt::Debug for AuthorizationCode {
    /// Writes a placeholder and never the code.
    ///
    /// # Security invariant
    ///
    /// The written text is constant, so a derived `Debug` on a container cannot
    /// disclose a code.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthorizationCode(<redacted>)")
    }
}

impl Drop for AuthorizationCode {
    /// Erases the code.
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A 128-bit double-submit cross-site request forgery (CSRF) protection token
/// minted by [`Entropy::csrf_token`].
///
/// Distinct from [`ParkedHandle`] and [`SessionId`] so an authorization flow
/// handle or session cookie cannot stand where a CSRF confirmation token
/// belongs.
///
/// # Security invariant
///
/// Always carries 128 bits of fresh randomness, erases its raw bytes on drop,
/// renders a fixed placeholder in [`fmt::Debug`], and encodes inside a
/// [`Zeroizing`] buffer. Parsing enforces exact 22-character canonical unpadded
/// base64url representation without heap allocation.
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct CsrfToken([u8; IDENTIFIER_LENGTH]);

impl CsrfToken {
    pub(crate) const fn new(bytes: [u8; IDENTIFIER_LENGTH]) -> CsrfToken {
        CsrfToken(bytes)
    }

    /// Parses a canonical 22-character unpadded base64url CSRF token.
    ///
    /// # Security invariant
    ///
    /// Enforces exact length before decoding, verifies canonical base64url
    /// re-encoding on stack-allocated zeroizing buffers, and carries no
    /// rejected input bytes in [`CsrfTokenError`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`CsrfTokenError::Malformed`] when the value is not a canonical
    /// 22-character unpadded base64url encoding of 16 bytes.
    pub fn parse(value: &str) -> Result<CsrfToken, CsrfTokenError> {
        let bytes =
            decode_canonical_base64url_secret::<IDENTIFIER_LENGTH, IDENTIFIER_ENCODED_LENGTH>(
                value,
            )
            .ok_or(CsrfTokenError::Malformed)?;
        Ok(CsrfToken::new(*bytes))
    }

    /// Returns the raw 16-byte CSRF token.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; IDENTIFIER_LENGTH] {
        &self.0
    }

    /// Encodes the token as canonical unpadded URL-safe base64 inside a
    /// zeroizing buffer.
    ///
    /// # Security invariant
    ///
    /// Wraps the encoded token in [`Zeroizing`] so it erases itself on drop.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(IDENTIFIER_ENCODED_LENGTH));
        URL_SAFE_NO_PAD.encode_string(self.0, &mut out);
        out
    }
}

impl fmt::Debug for CsrfToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CsrfToken(<redacted>)")
    }
}

impl Drop for CsrfToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The reason that a presented CSRF token was refused.
///
/// # Security invariant
///
/// Carries no received input text.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum CsrfTokenError {
    /// The value is not the canonical encoding of one minted CSRF token.
    #[error("the CSRF token is not the encoding of one minted token")]
    Malformed,
}

/// The reason that a presented authorization code was refused.
///
/// # Security invariant
///
/// The enum is closed and carries no text, so a rendering layer cannot disclose
/// the received value through the error and cannot separate one malformed value
/// from another. Every value that is not a minted code names no grant, so one
/// variant states every case.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum CodeError {
    /// The value is not the encoding of one minted code.
    #[error("the authorization code is not the encoding of one minted code")]
    Malformed,
}

/// The entropy capability, implemented over a synchronous byte-filling
/// [`RandomSource`].
///
/// The type is a [`Copy`] value and not a trait, so an implementation outside
/// this crate cannot exist: a caller supplies a [`RandomSource`] and receives
/// domain values, and it cannot substitute its own constructor for a session
/// identifier, a parked handle, a grant identifier, a CSRF token, or a code.
///
/// # Security invariant
///
/// Every minted value comes from one source inside this type, so the core cannot
/// fabricate a value and a caller cannot choose the bytes. A failure of the
/// source becomes [`Unavailable`] with the capability name `entropy`, so a
/// caller cannot mistake an outage for a value and a fault never names the
/// component that implements the source. Because the type derives [`Copy`],
/// capability contexts hold it directly by value without nested references.
///
/// ```
/// # use carozo::{Entropy, RandomSource, Unavailable};
/// struct Fixed;
///
/// impl RandomSource for Fixed {
///     fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable> {
///         dst.fill(0x42);
///         Ok(())
///     }
/// }
///
/// let source = Fixed;
/// let entropy = Entropy::new(&source);
/// let copied = entropy;
/// assert_eq!(format!("{copied:?}"), "Entropy");
/// assert!(copied.csrf_token().is_ok());
/// ```
///
/// ```compile_fail,E0603
/// // The constructor of a session identifier is crate visible, so a caller
/// // outside this crate cannot produce one.
/// let _ = carozo::SessionId::new([0u8; 16]);
/// ```
#[derive(Clone, Copy)]
pub struct Entropy<'a> {
    source: &'a dyn RandomSource,
}

impl<'a> Entropy<'a> {
    /// Creates the capability over a source.
    ///
    /// # Security invariant
    ///
    /// The argument is a capability, not a byte buffer, so the caller supplies
    /// the source of randomness and never the randomness itself. The
    /// constructor takes no capability that performs input or output.
    #[must_use]
    pub const fn new(source: &'a dyn RandomSource) -> Entropy<'a> {
        Entropy { source }
    }

    /// Fills a fixed-size zeroizing array from the underlying random source.
    fn fill_array<const N: usize>(&self) -> Result<Zeroizing<[u8; N]>, Unavailable> {
        let mut bytes = Zeroizing::new([0u8; N]);
        self.source
            .fill(bytes.as_mut())
            .map_err(|_| unavailable())?;
        Ok(bytes)
    }

    /// Mints a session identifier.
    ///
    /// # Security invariant
    ///
    /// The value comes from the source and carries one hundred and twenty-eight
    /// bits, so a guess names no session. A source failure becomes
    /// [`Unavailable`] with the capability name `entropy`, so the caller cannot
    /// mistake an outage for a value and the fault names no component.
    pub fn session_id(&self) -> Result<SessionId, Unavailable> {
        let bytes = self.fill_array::<IDENTIFIER_LENGTH>()?;
        Ok(SessionId::new(*bytes))
    }

    /// Mints a parked request handle.
    ///
    /// # Security invariant
    ///
    /// The value comes from the source and carries one hundred and twenty-eight
    /// bits, so a guess names no parked request. A source failure becomes
    /// [`Unavailable`] with the capability name `entropy`.
    pub fn parked_handle(&self) -> Result<ParkedHandle, Unavailable> {
        let bytes = self.fill_array::<IDENTIFIER_LENGTH>()?;
        Ok(ParkedHandle::new(*bytes))
    }

    /// Mints a grant identifier.
    ///
    /// # Security invariant
    ///
    /// The value comes from the source and carries one hundred and twenty-eight
    /// bits, so a guess names no grant. A source failure becomes
    /// [`Unavailable`] with the capability name `entropy`.
    pub fn grant_id(&self) -> Result<GrantId, Unavailable> {
        let bytes = self.fill_array::<IDENTIFIER_LENGTH>()?;
        Ok(GrantId::new(*bytes))
    }

    /// Mints an authorization code.
    ///
    /// # Security invariant
    ///
    /// The value comes from the source and carries two hundred and fifty-six
    /// bits, so a guess does not reach the code before it expires. A source
    /// failure becomes [`Unavailable`] with the capability name `entropy`.
    pub fn authorization_code(&self) -> Result<AuthorizationCode, Unavailable> {
        let bytes = self.fill_array::<AUTHORIZATION_CODE_LENGTH>()?;
        Ok(AuthorizationCode::new(*bytes))
    }

    /// Mints a per-token identifier (`jti`) for one access token.
    ///
    /// # Security invariant
    ///
    /// The value comes from the source and carries one hundred and twenty-eight
    /// bits, so each access token issued across refresh rotations receives a
    /// distinct `jti`. A source failure becomes [`Unavailable`] with the
    /// capability name `entropy`.
    pub fn token_id(&self) -> Result<TokenId, Unavailable> {
        let bytes = self.fill_array::<IDENTIFIER_LENGTH>()?;
        Ok(TokenId::new(*bytes))
    }

    /// Mints a rotating refresh token.
    ///
    /// # Security invariant
    ///
    /// The value comes from the source and carries two hundred and fifty-six
    /// bits, so a guess names no active refresh token. A source failure becomes
    /// [`Unavailable`] with the capability name `entropy`.
    pub fn refresh_token(&self) -> Result<RefreshToken, Unavailable> {
        let bytes = self.fill_array::<REFRESH_TOKEN_LENGTH>()?;
        Ok(RefreshToken::new(*bytes))
    }

    /// Mints a single-use ceremony challenge identifier.
    ///
    /// # Security invariant
    ///
    /// Carries 128 bits of fresh randomness from the source. A source failure
    /// becomes [`Unavailable`] with the capability name `entropy`.
    pub fn challenge_id(&self) -> Result<ChallengeId, Unavailable> {
        let bytes = self.fill_array::<IDENTIFIER_LENGTH>()?;
        Ok(ChallengeId::new(*bytes))
    }

    /// Mints a 128-bit double-submit CSRF protection token.
    ///
    /// # Security invariant
    ///
    /// Carries 128 bits of fresh randomness from the source. A source failure
    /// becomes [`Unavailable`] with the capability name `entropy`.
    pub fn csrf_token(&self) -> Result<CsrfToken, Unavailable> {
        let bytes = self.fill_array::<IDENTIFIER_LENGTH>()?;
        Ok(CsrfToken::new(*bytes))
    }

    /// Mints a fresh shared HMAC secret for an RFC 6238 TOTP factor.
    ///
    /// # Security invariant
    ///
    /// Produces 20 bytes (160 bits) for `SHA1` and 32 bytes (256 bits) for
    /// `SHA256`, wrapping the secret in a zeroizing [`TotpSecret`].
    pub fn totp_secret(&self, algorithm: TotpHash) -> Result<TotpSecret, Unavailable> {
        let mut secret_bytes = Zeroizing::new(vec![0u8; algorithm.secret_length()]);
        self.source
            .fill(secret_bytes.as_mut_slice())
            .map_err(|_| unavailable())?;
        let secret = TotpSecret::from_bytes(core::mem::take(&mut *secret_bytes))
            .expect("TotpHash::secret_length always falls in the valid TOTP secret range");
        Ok(secret)
    }

    /// Mints a fresh set of [`RECOVERY_CODE_COUNT`] single-use recovery codes.
    ///
    /// # Security invariant
    ///
    /// Each recovery code carries 80 bits of independent randomness drawn from
    /// the source. A source failure becomes [`Unavailable`] with the capability
    /// name `entropy`.
    pub fn recovery_codes(&self) -> Result<Vec<RecoveryCode>, Unavailable> {
        let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        for _ in 0..RECOVERY_CODE_COUNT {
            let bytes = self.fill_array::<IDENTIFIER_LENGTH>()?;
            codes.push(RecoveryCode::from_random_bytes(&bytes));
        }
        Ok(codes)
    }

    /// Mints a 256-bit WebAuthn ceremony challenge.
    ///
    /// # Security invariant
    ///
    /// Carries 256 bits of fresh randomness from the source, satisfying the W3C
    /// WebAuthn minimum challenge entropy requirement.
    pub fn webauthn_challenge(&self) -> Result<WebAuthnChallenge, Unavailable> {
        let bytes = self.fill_array::<32>()?;
        Ok(WebAuthnChallenge::new(*bytes))
    }

    /// Mints a 256-bit pushed authorization request URI handle (RFC 9126
    /// section 2.2).
    ///
    /// # Security invariant
    ///
    /// Carries 256 bits of fresh randomness from the source, exceeding both the
    /// RFC 6749 section 10.10 160-bit and RFC 9101 section 10.2(d) 128-bit
    /// entropy floors. A source failure becomes [`Unavailable`] with the
    /// capability name `entropy`.
    pub fn par_request_uri(&self) -> Result<ParRequestUri, Unavailable> {
        let bytes = self.fill_array::<PAR_HANDLE_BYTES>()?;
        Ok(ParRequestUri::new(*bytes))
    }
}

impl fmt::Debug for Entropy<'_> {
    /// Writes the capability name and never the source.
    ///
    /// # Security invariant
    ///
    /// The written text names the capability alone, so a diagnostic cannot
    /// disclose the component that implements the source.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Entropy")
    }
}

/// Builds the fault that reports the capability.
///
/// The function discards the name that the source reported on purpose, so the
/// fault that reaches a caller names the capability and never the component
/// that implements the source.
fn unavailable() -> Unavailable {
    Unavailable::new("entropy")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A source that yields a distinct value on every call.
    #[derive(Default)]
    struct Sequence {
        next: AtomicU64,
    }

    impl RandomSource for Sequence {
        fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable> {
            let counter = self.next.fetch_add(1, Ordering::Relaxed);
            dst.fill(0);
            let bytes = counter.to_be_bytes();
            let prefix = dst.len().min(bytes.len());
            dst[..prefix].copy_from_slice(&bytes[..prefix]);
            Ok(())
        }
    }

    /// A source that reports a failure under its own name.
    struct Broken;

    impl RandomSource for Broken {
        fn fill(&self, _dst: &mut [u8]) -> Result<(), Unavailable> {
            Err(Unavailable::new("a_fixture_source"))
        }
    }

    proptest! {
        // Every minted value differs from every other one in a sample, and it
        // carries the length that the constant states.
        #[test]
        fn every_minted_value_differs_across_a_sample(count in 1usize..=512) {
            let source = Sequence::default();
            let entropy = Entropy::new(&source);
            let mut identifiers = HashSet::new();
            let mut codes = HashSet::new();
            for _ in 0..count {
                let session = entropy.session_id().expect("the source answers");
                prop_assert_eq!(session.as_bytes().len(), IDENTIFIER_LENGTH);
                prop_assert!(identifiers.insert(session.as_bytes().to_vec()));

                let grant = entropy.grant_id().expect("the source answers");
                prop_assert_eq!(grant.as_bytes().len(), IDENTIFIER_LENGTH);
                prop_assert!(identifiers.insert(grant.as_bytes().to_vec()));

                let handle = entropy.parked_handle().expect("the source answers");
                prop_assert_eq!(handle.as_bytes().len(), IDENTIFIER_LENGTH);
                prop_assert!(identifiers.insert(handle.as_bytes().to_vec()));

                let csrf = entropy.csrf_token().expect("the source answers");
                prop_assert_eq!(csrf.as_bytes().len(), IDENTIFIER_LENGTH);
                prop_assert!(identifiers.insert(csrf.as_bytes().to_vec()));

                let code = entropy.authorization_code().expect("the source answers");
                prop_assert_eq!(code.as_bytes().len(), AUTHORIZATION_CODE_LENGTH);
                prop_assert!(codes.insert(code.as_bytes().to_vec()));
            }
            prop_assert_eq!(identifiers.len(), count * 4);
            prop_assert_eq!(codes.len(), count);
        }
    }

    #[test]
    fn a_source_failure_names_the_capability_and_never_the_source() {
        let source = Broken;
        let entropy = Entropy::new(&source);
        let error = entropy.session_id().expect_err("the source fails");
        assert_eq!(error, Unavailable::new("entropy"));
        assert_eq!(error.to_string(), "the entropy capability is unavailable");
        assert!(!error.to_string().contains("a_fixture_source"));

        let error = entropy.authorization_code().expect_err("the source fails");
        assert_eq!(error, Unavailable::new("entropy"));
    }

    #[test]
    fn a_minted_code_carries_its_encoded_form() {
        let source = Sequence::default();
        let entropy = Entropy::new(&source);
        let code = entropy.authorization_code().expect("the source answers");
        let encoded = code.encode();
        assert_eq!(encoded.len(), 43);
        assert!(!encoded.contains('='));
        assert_eq!(format!("{code:?}"), "AuthorizationCode(<redacted>)");
    }

    #[test]
    fn csrf_token_round_trips_redacts_and_rejects_malformed() {
        let source = Sequence::default();
        let entropy = Entropy::new(&source);
        let csrf = entropy.csrf_token().expect("the source answers");
        let encoded = csrf.encode();
        assert_eq!(encoded.len(), IDENTIFIER_ENCODED_LENGTH);
        assert_eq!(CsrfToken::parse(&encoded), Ok(csrf.clone()));
        assert_eq!(format!("{csrf:?}"), "CsrfToken(<redacted>)");
        assert_eq!(CsrfToken::parse(""), Err(CsrfTokenError::Malformed));
        assert_eq!(
            CsrfToken::parse(&format!("{}=", encoded.as_str())),
            Err(CsrfTokenError::Malformed)
        );
        let non_canonical = format!("{}{}", &encoded[..IDENTIFIER_ENCODED_LENGTH - 1], "E");
        assert_eq!(
            CsrfToken::parse(&non_canonical),
            Err(CsrfTokenError::Malformed)
        );
        assert_eq!(format!("{entropy:?}"), "Entropy");
    }

    #[test]
    fn refresh_token_and_token_id_round_trip_and_reject_malformed() {
        let source = Sequence::default();
        let entropy = Entropy::new(&source);
        let refresh = entropy.refresh_token().expect("the source answers");
        let encoded = refresh.encode();
        assert_eq!(encoded.len(), 43);
        assert_eq!(RefreshToken::parse(&encoded), Ok(refresh.clone()));
        assert_eq!(format!("{refresh:?}"), "RefreshToken(<redacted>)");
        assert_eq!(RefreshToken::parse(""), Err(RefreshTokenError::Malformed));
        assert_eq!(
            RefreshToken::parse(&format!("{}=", encoded.as_str())),
            Err(RefreshTokenError::Malformed)
        );
        // Non-canonical trailing bit must be refused.
        let mut non_canonical = encoded.clone();
        non_canonical.pop();
        non_canonical.push('B');
        if non_canonical != encoded {
            let parsed = RefreshToken::parse(&non_canonical);
            if let Ok(other) = parsed {
                assert_eq!(other.encode(), non_canonical);
            }
        }

        let token_id = entropy.token_id().expect("the source answers");
        let copied_id: TokenId = token_id;
        let id_text = copied_id.encode();
        assert_eq!(id_text.len(), 22);
        assert_eq!(TokenId::parse(&id_text), Ok(token_id));
        assert_eq!(token_id.to_string(), id_text);
        assert_eq!(TokenId::parse("short"), Err(TokenIdError::Malformed));
        assert_eq!(
            TokenId::parse(&format!("{id_text}=")),
            Err(TokenIdError::Malformed)
        );
    }
}
