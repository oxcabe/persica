//! The digest values that a store keeps in place of a secret.

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, Zeroizing};

use crate::client::ClientIdentifier;
use crate::entropy::{AuthorizationCode, IDENTIFIER_LENGTH, RefreshToken, TokenId};
use crate::federation::TrustedIssuerId;
use crate::key::JwkThumbprint;
use crate::par::{PAR_HANDLE_BYTES, PAR_REQUEST_URI_PREFIX, ParRequestUri};
use crate::session::SessionId;

/// Domain separation prefix hashed before refresh token bytes.
const REFRESH_TOKEN_DOMAIN: &[u8] = b"carozo-refresh-token\0";

/// Domain separation prefix hashed before access token identifier (`jti`) bytes.
const ACCESS_TOKEN_DOMAIN: &[u8] = b"carozo-access-token-jti\0";

/// Domain separation prefix hashed before `private_key_jwt` client assertion
/// `jti` entries.
const CLIENT_ASSERTION_JTI_DOMAIN: &[u8] = b"carozo-client-assertion-jti\0";

/// Domain separation prefix hashed before DPoP proof `jti` entries.
const DPOP_PROOF_JTI_DOMAIN: &[u8] = b"carozo-dpop-proof-jti\0";

/// Domain separation prefix hashed before external federated assertion `jti`
/// entries.
const EXTERNAL_ASSERTION_JTI_DOMAIN: &[u8] = b"carozo-external-assertion-jti\0";

/// Domain separation prefix hashed before single-use external federated
/// assertion compact token digests.
const EXTERNAL_ASSERTION_DIGEST_DOMAIN: &[u8] = b"carozo-external-assertion-digest\0";

/// Domain separation prefix hashed before pushed authorization request URI
/// values.
const PAR_REQUEST_URI_DOMAIN: &[u8] = b"carozo-par-request-uri\0";

/// The length of an encoded session identifier, in bytes.
///
/// A session identifier is [`IDENTIFIER_LENGTH`] bytes in unpadded base64url,
/// which always encodes to twenty-two characters.
const ENCODED_SESSION_ID_LENGTH: usize = 22;

/// The length of one digest, in bytes.
///
/// The length is the SHA-256 output size, and it is fixed for every digest
/// type. A truncated digest is therefore unrepresentable, so a comparison
/// cannot succeed against a prefix of another value.
pub const DIGEST_LENGTH: usize = 32;

/// Exact byte length of a canonical unpadded base64url 32-byte digest.
const DIGEST_ENCODED_LENGTH: usize = 43;

/// Prefix required on serialized SHA-256 secret verifiers.
const SHA256_VERIFIER_PREFIX: &str = "sha256$";

/// Exact byte length of a serialized SHA-256 secret verifier string.
pub(crate) const SHA256_VERIFIER_LENGTH: usize =
    SHA256_VERIFIER_PREFIX.len() + DIGEST_ENCODED_LENGTH;

/// Decodes an exact-length canonical unpadded base64url string into a
/// stack-allocated byte array without heap allocation.
///
/// The encoded length `E` must equal the unpadded base64url length of `N`
/// bytes. This helper refuses inputs of any other length, invalid characters,
/// padding, and non-canonical trailing bits.
pub(crate) fn decode_canonical_base64url<const N: usize, const E: usize>(
    value: &str,
) -> Option<[u8; N]> {
    const {
        let expected = (N / 3) * 4
            + match N % 3 {
                0 => 0,
                1 => 2,
                _ => 3,
            };
        assert!(
            E == expected,
            "encoded length E must match the unpadded base64url length of N bytes"
        );
    }
    if value.len() != E {
        return None;
    }
    let mut bytes = [0_u8; N];
    let written = URL_SAFE_NO_PAD.decode_slice(value, &mut bytes).ok()?;
    if written != N {
        return None;
    }
    let mut canonical = [0_u8; E];
    let encoded_len = URL_SAFE_NO_PAD.encode_slice(bytes, &mut canonical).ok()?;
    if encoded_len != E || canonical != value.as_bytes() {
        return None;
    }
    Some(bytes)
}

/// Decodes an exact-length canonical unpadded base64url secret string into a
/// zeroizing stack-allocated byte array without heap allocation.
///
/// Both the decoded bytes and the canonical re-encoding buffer live inside
/// [`Zeroizing`] stack arrays, so every early return erases partial secret
/// material before unwinding the frame.
pub(crate) fn decode_canonical_base64url_secret<const N: usize, const E: usize>(
    value: &str,
) -> Option<Zeroizing<[u8; N]>> {
    const {
        let expected = (N / 3) * 4
            + match N % 3 {
                0 => 0,
                1 => 2,
                _ => 3,
            };
        assert!(
            E == expected,
            "encoded length E must match the unpadded base64url length of N bytes"
        );
    }
    if value.len() != E {
        return None;
    }
    let mut bytes = Zeroizing::new([0_u8; N]);
    let written = URL_SAFE_NO_PAD.decode_slice(value, bytes.as_mut()).ok()?;
    if written != N {
        return None;
    }
    let mut canonical = Zeroizing::new([0_u8; E]);
    let encoded_len = URL_SAFE_NO_PAD
        .encode_slice(bytes.as_slice(), canonical.as_mut())
        .ok()?;
    if encoded_len != E || canonical.as_slice() != value.as_bytes() {
        return None;
    }
    Some(bytes)
}

/// Shared internal SHA-256 secret digest backing [`crate::AdminTokenHash`] and
/// [`crate::ClientSecretHash`].
///
/// Keeping this type crate-private preserves compile-time separation between
/// administrative token verifiers and confidential client secret verifiers
/// while unifying verifier parsing, formatting, constant-time comparison,
/// redaction, and drop zeroization in one module.
#[derive(Clone, Hash, PartialEq, Eq)]
pub(crate) struct Sha256SecretHash([u8; DIGEST_LENGTH]);

impl Sha256SecretHash {
    /// Derives a fixed-length SHA-256 digest from raw secret bytes.
    #[must_use]
    pub(crate) fn from_secret_bytes(secret: &[u8]) -> Sha256SecretHash {
        Sha256SecretHash(carozo_crypto::sha256(secret))
    }

    /// Parses a canonical `sha256$<43-char base64url>` verifier string on stack
    /// buffers without heap allocation.
    #[must_use]
    pub(crate) fn parse_verifier(value: &str) -> Option<Sha256SecretHash> {
        if value.len() != SHA256_VERIFIER_LENGTH {
            return None;
        }
        let encoded = value.strip_prefix(SHA256_VERIFIER_PREFIX)?;
        let bytes =
            decode_canonical_base64url_secret::<DIGEST_LENGTH, DIGEST_ENCODED_LENGTH>(encoded)?;
        Some(Sha256SecretHash(*bytes))
    }

    /// Formats the verifier in canonical `sha256$<base64url>` form inside a
    /// zeroizing buffer.
    #[must_use]
    pub(crate) fn encode_verifier(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(SHA256_VERIFIER_LENGTH));
        out.push_str(SHA256_VERIFIER_PREFIX);
        URL_SAFE_NO_PAD.encode_string(self.0, &mut out);
        out
    }

    /// Reports whether `presented` hashes to this digest using constant-time
    /// comparison and zeroizing the candidate digest before returning.
    #[must_use]
    pub(crate) fn verify(&self, presented: &[u8]) -> bool {
        let candidate = Zeroizing::new(carozo_crypto::sha256(presented));
        bool::from(self.0.ct_eq(candidate.as_slice()))
    }
}

impl fmt::Debug for Sha256SecretHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Sha256SecretHash(<redacted>)")
    }
}

impl Drop for Sha256SecretHash {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Writes the base64url form of a digest without padding or heap allocation.
fn write_encoded(formatter: &mut fmt::Formatter<'_>, bytes: &[u8; DIGEST_LENGTH]) -> fmt::Result {
    let mut encoded = [0_u8; DIGEST_ENCODED_LENGTH];
    let written = URL_SAFE_NO_PAD
        .encode_slice(bytes, &mut encoded)
        .expect("32 bytes encode into 43 unpadded base64url bytes");
    let text = core::str::from_utf8(&encoded[..written]).expect("base64url output is valid ASCII");
    formatter.write_str(text)
}

/// The digest of a session identifier, which is the form that a store keeps.
///
/// The type is separate from [`crate::SessionId`], so a store never receives
/// the value that a cookie carries and a value that a port receives cannot be
/// presented as a cookie.
///
/// # Security invariant
///
/// The value is a digest and not an identifier, so a party that reads the store
/// holds no value that a browser accepts as a session cookie. The digest has a
/// fixed length, so a comparison cannot succeed against a prefix of another
/// digest.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct SessionHash([u8; DIGEST_LENGTH]);

impl SessionHash {
    /// Wraps the digest of a session identifier.
    ///
    /// # Security invariant
    ///
    /// The argument is a fixed-length array, so a truncated or padded digest is
    /// unrepresentable. The constructor computes no hash, so it cannot silently
    /// store the identifier in place of its digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LENGTH]) -> SessionHash {
        SessionHash(bytes)
    }

    /// Derives the stored digest of a session identifier.
    ///
    /// The sign-in use case mints an identifier through the entropy capability
    /// and hands the digest to the session store, so the store never receives
    /// the value that the browser carries as a cookie.
    ///
    /// # Security invariant
    ///
    /// The derivation is SHA-256 over the identifier bytes, so it is one way:
    /// a party that reads the store cannot recover the cookie value from the
    /// digest. The digest has a fixed length, so a comparison cannot succeed
    /// against a prefix. The derivation is the only path from an identifier to
    /// this type, and it never copies the identifier into the result.
    #[must_use]
    pub fn from_id(id: &SessionId) -> SessionHash {
        SessionHash(carozo_crypto::sha256(id.as_bytes()))
    }

    /// Derives the stored digest from an encoded session identifier.
    ///
    /// This method decodes the identifier with the same unpadded base64url
    /// encoding that [`SessionId::encode`] produces, verifies canonical
    /// encoding and exact [`IDENTIFIER_LENGTH`] byte length on stack-allocated
    /// zeroizing buffers, and computes its SHA-256 digest.
    ///
    /// # Security invariant
    ///
    /// The length check runs before decoding so oversized input never reaches
    /// the decoder. Both decoded bytes and canonical re-encoding live inside
    /// stack-allocated [`Zeroizing`] arrays with zero heap allocation, and any
    /// malformed or non-canonical encoding returns `None`.
    #[must_use]
    pub fn from_encoded_id(value: &str) -> Option<SessionHash> {
        let bytes = decode_canonical_base64url_secret::<
            IDENTIFIER_LENGTH,
            ENCODED_SESSION_ID_LENGTH,
        >(value)?;
        Some(SessionHash(carozo_crypto::sha256(bytes.as_slice())))
    }

    /// Returns the digest bytes.
    ///
    /// # Security invariant
    ///
    /// The slice is the digest and never the identifier, so a caller that
    /// stores or compares it handles the value that cannot be presented.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LENGTH] {
        &self.0
    }
}

impl fmt::Display for SessionHash {
    /// Writes the base64url form of the digest.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_encoded(formatter, &self.0)
    }
}

/// The digest of an authorization code, which is the form that a store keeps.
///
/// # Security invariant
///
/// The type is distinct from [`crate::AuthorizationCode`], so the value that a
/// store holds cannot be presented at the token endpoint, and it is distinct
/// from every other digest, so a session hash cannot stand where a code digest
/// belongs.
///
/// ```compile_fail,E0308
/// # use carozo::{CodeHash, SessionHash};
/// let session = SessionHash::from_bytes([0u8; 32]);
/// // A session digest is not a code digest, and the compiler refuses the
/// // assignment even though the two have the same shape.
/// let _: CodeHash = session;
/// ```
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct CodeHash([u8; DIGEST_LENGTH]);

impl CodeHash {
    /// Wraps the digest of an authorization code.
    ///
    /// # Security invariant
    ///
    /// The argument is a fixed-length array, so a truncated digest is
    /// unrepresentable and a comparison cannot succeed against a prefix.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LENGTH]) -> CodeHash {
        CodeHash(bytes)
    }

    /// Derives the stored digest of an authorization code.
    ///
    /// The consent decision mints a code and hands the digest to the grant
    /// store, so the store never receives the value that the redirect carries.
    /// The token endpoint derives the same digest from the presented code and
    /// redeems it, so one derivation decides both sides of the comparison.
    ///
    /// # Security invariant
    ///
    /// The derivation is SHA-256 over the code bytes, so it is one way: a party
    /// that reads the digest cannot recover the code from it. The digest has a
    /// fixed length, so a comparison cannot succeed against a prefix. The
    /// derivation is the only path from a code to this type, and it never
    /// copies the code into the result.
    #[must_use]
    pub fn from_code(code: &AuthorizationCode) -> CodeHash {
        CodeHash(carozo_crypto::sha256(code.as_bytes()))
    }

    /// Returns the digest bytes.
    ///
    /// # Security invariant
    ///
    /// The slice is the digest and never the code, so a caller that stores or
    /// compares it handles the value that cannot be redeemed.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LENGTH] {
        &self.0
    }
}

impl fmt::Display for CodeHash {
    /// Writes the base64url form of the digest.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_encoded(formatter, &self.0)
    }
}

/// The digest of a bearer token, which is the form that a store keeps.
///
/// A store that resolves a token by its digest keeps no value that a client can
/// present, so a read of the store does not disclose a credential.
///
/// # Security invariant
///
/// The type is distinct from an authorization code and from every other digest,
/// so a code cannot stand where a token digest belongs. The fixed length makes a
/// truncated digest unrepresentable.
///
/// ```compile_fail,E0308
/// # use carozo::{AuthorizationCode, TokenHash};
/// fn store(_token: TokenHash) {}
/// # fn assemble(code: AuthorizationCode) {
/// // An authorization code is not a token digest. A store that accepted one
/// // would keep a redeemable value where it must keep a digest, and the
/// // compiler refuses the argument.
/// store(code);
/// # }
/// ```
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct TokenHash([u8; DIGEST_LENGTH]);

impl TokenHash {
    /// Wraps the digest of a bearer token.
    ///
    /// # Security invariant
    ///
    /// The argument is a fixed-length array, so a truncated digest is
    /// unrepresentable and a comparison cannot succeed against a prefix.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LENGTH]) -> TokenHash {
        TokenHash(bytes)
    }

    /// Derives the stored digest of one [`RefreshToken`] in the refresh-token
    /// hash domain.
    ///
    /// # Security invariant
    ///
    /// The derivation hashes a fixed domain-separation tag followed by the
    /// refresh token bytes through [`carozo_crypto::sha256_chunks`] without
    /// copying the secret into an intermediate buffer. A refresh token digest
    /// never collides with an access token identifier digest even on identical
    /// underlying bytes, and a party reading the store cannot recover the
    /// bearer refresh token.
    #[must_use]
    pub fn from_refresh_token(token: &RefreshToken) -> TokenHash {
        TokenHash(carozo_crypto::sha256_chunks(&[
            REFRESH_TOKEN_DOMAIN,
            token.as_bytes(),
        ]))
    }

    /// Derives the stored digest of one access token [`TokenId`] (`jti`) in the
    /// access-token hash domain.
    ///
    /// # Security invariant
    ///
    /// The derivation hashes a domain-separation tag distinct from
    /// [`TokenHash::from_refresh_token`] through [`carozo_crypto::sha256_chunks`],
    /// so an access token identifier can never collide with a refresh token
    /// entry in the same store index.
    #[must_use]
    pub fn from_token_id(id: &TokenId) -> TokenHash {
        TokenHash(carozo_crypto::sha256_chunks(&[
            ACCESS_TOKEN_DOMAIN,
            id.as_bytes(),
        ]))
    }

    /// Returns the digest bytes.
    ///
    /// # Security invariant
    ///
    /// The slice is the digest and never the token, so a caller that stores or
    /// compares it holds nothing that a client can present.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LENGTH] {
        &self.0
    }
}

impl fmt::Display for TokenHash {
    /// Writes the base64url form of the digest.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_encoded(formatter, &self.0)
    }
}

/// The domain-separated SHA-256 digest of a single-use `jti` tracked for replay
/// prevention across `private_key_jwt` client assertions and DPoP proofs.
///
/// # Security invariant
///
/// Distinct from [`TokenHash`], [`CodeHash`], and [`SessionHash`] at compile
/// time, and uses length-prefixed domain separation so client assertion `jti`
/// values for different clients and DPoP proof `jti` values for different keys
/// can never collide.
///
/// ```compile_fail,E0308
/// # use carozo::{ReplayJtiHash, TokenHash};
/// let token = TokenHash::from_bytes([0u8; 32]);
/// let _: ReplayJtiHash = token;
/// ```
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct ReplayJtiHash([u8; DIGEST_LENGTH]);

impl ReplayJtiHash {
    /// Wraps a fixed-length 32-byte replay digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LENGTH]) -> ReplayJtiHash {
        ReplayJtiHash(bytes)
    }

    /// Derives the domain-separated replay digest for one `private_key_jwt`
    /// client assertion scoped to `client` and `jti`.
    ///
    /// # Security invariant
    ///
    /// Prepends a fixed domain label and big-endian client length prefix so two
    /// distinct `(client, jti)` pairs cannot collide across a concatenation
    /// boundary.
    #[must_use]
    pub fn for_client_assertion(client: &ClientIdentifier, jti: &str) -> ReplayJtiHash {
        let client_bytes = client.as_str().as_bytes();
        let client_len = u16::try_from(client_bytes.len())
            .expect("ClientIdentifier fits in u16")
            .to_be_bytes();
        ReplayJtiHash(carozo_crypto::sha256_chunks(&[
            CLIENT_ASSERTION_JTI_DOMAIN,
            &client_len,
            client_bytes,
            jti.as_bytes(),
        ]))
    }

    /// Derives the domain-separated replay digest for one DPoP proof scoped to
    /// `jkt` and `jti`.
    ///
    /// # Security invariant
    ///
    /// Uses a domain prefix distinct from [`ReplayJtiHash::for_client_assertion`]
    /// and a fixed-width 43-byte [`JwkThumbprint`] so DPoP `jti` entries never
    /// collide with client assertion entries or other keys.
    #[must_use]
    pub fn for_dpop_proof(jkt: &JwkThumbprint, jti: &str) -> ReplayJtiHash {
        ReplayJtiHash(carozo_crypto::sha256_chunks(&[
            DPOP_PROOF_JTI_DOMAIN,
            jkt.as_str().as_bytes(),
            &[0],
            jti.as_bytes(),
        ]))
    }

    /// Derives the domain-separated replay digest for one external federated
    /// assertion `jti` scoped to `issuer`.
    ///
    /// # Security invariant
    ///
    /// Prepends a distinct domain tag and length-prefixed [`TrustedIssuerId`]
    /// so external assertion `jti` digests never collide across issuers or
    /// with first-party client assertions and DPoP proofs.
    #[must_use]
    pub fn for_external_assertion_jti(issuer: &TrustedIssuerId, jti: &str) -> ReplayJtiHash {
        let issuer_bytes = issuer.as_str().as_bytes();
        let issuer_len = u16::try_from(issuer_bytes.len())
            .expect("TrustedIssuerId fits in u16")
            .to_be_bytes();
        ReplayJtiHash(carozo_crypto::sha256_chunks(&[
            EXTERNAL_ASSERTION_JTI_DOMAIN,
            &issuer_len,
            issuer_bytes,
            jti.as_bytes(),
        ]))
    }

    /// Derives the domain-separated single-use replay digest for one compact
    /// external assertion under [`crate::ExternalReplayPolicy::SingleUseTokenDigest`].
    ///
    /// # Security invariant
    ///
    /// Uses a domain prefix distinct from
    /// [`ReplayJtiHash::for_external_assertion_jti`] and hashes the exact
    /// compact assertion bytes scoped by length-prefixed [`TrustedIssuerId`].
    #[must_use]
    pub fn for_external_assertion_digest(
        issuer: &TrustedIssuerId,
        compact_assertion: &str,
    ) -> ReplayJtiHash {
        let issuer_bytes = issuer.as_str().as_bytes();
        let issuer_len = u16::try_from(issuer_bytes.len())
            .expect("TrustedIssuerId fits in u16")
            .to_be_bytes();
        ReplayJtiHash(carozo_crypto::sha256_chunks(&[
            EXTERNAL_ASSERTION_DIGEST_DOMAIN,
            &issuer_len,
            issuer_bytes,
            compact_assertion.as_bytes(),
        ]))
    }

    /// Returns the 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LENGTH] {
        &self.0
    }
}

impl fmt::Display for ReplayJtiHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_encoded(formatter, &self.0)
    }
}

/// The domain-separated SHA-256 digest of a pushed authorization request URI,
/// which is the form that [`crate::Sessions`] keeps.
///
/// Stores never receive the plaintext `request_uri`, so a party that reads
/// stored state cannot present a stored digest at the authorization endpoint.
///
/// # Security invariant
///
/// Distinct from [`crate::ParRequestUri`] and every other digest type at
/// compile time. Derivation prepends `"carozo-par-request-uri\0"` before hashing
/// the canonical request URI, redacts [`fmt::Debug`], and erases the digest
/// bytes on drop.
///
/// ```compile_fail,E0308
/// # use carozo::ParHandleHash;
/// // A raw string cannot construct a ParHandleHash.
/// let _ = ParHandleHash::from_request_uri("urn:ietf:params:oauth:request_uri:example");
/// ```
///
/// ```compile_fail,E0308
/// # use carozo::{ParHandleHash, SessionHash};
/// let session = SessionHash::from_bytes([0u8; 32]);
/// let _: ParHandleHash = session;
/// ```
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct ParHandleHash([u8; DIGEST_LENGTH]);

impl ParHandleHash {
    /// Wraps a fixed-length 32-byte pushed authorization request digest.
    ///
    /// # Security invariant
    ///
    /// The fixed array length makes truncated digests unrepresentable.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LENGTH]) -> ParHandleHash {
        ParHandleHash(bytes)
    }

    /// Derives the domain-separated SHA-256 digest for `uri`.
    ///
    /// # Security invariant
    ///
    /// Hashes `"carozo-par-request-uri\0" || uri.encode()` using
    /// [`carozo_crypto::sha256_chunks`] and a stack-allocated zeroizing encoding
    /// buffer with zero heap allocation, so plaintext handles never cross into
    /// storage adapters or linger in memory.
    #[must_use]
    pub fn from_request_uri(uri: &ParRequestUri) -> ParHandleHash {
        const {
            assert!(PAR_HANDLE_BYTES == DIGEST_LENGTH);
        }
        let mut encoded_handle = Zeroizing::new([0_u8; DIGEST_ENCODED_LENGTH]);
        let written = URL_SAFE_NO_PAD
            .encode_slice(uri.as_bytes(), encoded_handle.as_mut())
            .expect("32 bytes encode into 43 unpadded base64url bytes");
        debug_assert_eq!(written, DIGEST_ENCODED_LENGTH);
        ParHandleHash(carozo_crypto::sha256_chunks(&[
            PAR_REQUEST_URI_DOMAIN,
            PAR_REQUEST_URI_PREFIX.as_bytes(),
            &encoded_handle[..written],
        ]))
    }

    /// Returns the 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LENGTH] {
        &self.0
    }
}

impl fmt::Debug for ParHandleHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ParHandleHash(<redacted>)")
    }
}

impl Drop for ParHandleHash {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn digest_strategy() -> impl Strategy<Value = [u8; DIGEST_LENGTH]> {
        proptest::array::uniform32(any::<u8>())
    }

    proptest! {
        // The rendering and the bytes agree, and the three digest types carry
        // the same value without becoming interchangeable.
        #[test]
        fn a_digest_renders_its_own_bytes(bytes in digest_strategy()) {
            let session = SessionHash::from_bytes(bytes);
            let code = CodeHash::from_bytes(bytes);
            let token = TokenHash::from_bytes(bytes);
            prop_assert_eq!(session.as_bytes(), &bytes);
            prop_assert_eq!(code.as_bytes(), &bytes);
            prop_assert_eq!(token.as_bytes(), &bytes);
            prop_assert_eq!(session.to_string(), session.to_string());
            prop_assert_eq!(session.to_string().len(), 43);
            prop_assert!(!session.to_string().contains('='));
            prop_assert_eq!(session.to_string(), code.to_string());
            prop_assert_eq!(code.to_string(), token.to_string());
        }

        // Two digests that differ in one byte render differently, so a stored
        // key cannot collide through the encoding.
        #[test]
        fn one_byte_changes_the_rendering(bytes in digest_strategy(), index in 0usize..DIGEST_LENGTH) {
            let mut other = bytes;
            other[index] ^= 0x01;
            prop_assert_ne!(
                CodeHash::from_bytes(bytes).to_string(),
                CodeHash::from_bytes(other).to_string()
            );
        }
    }

    #[test]
    fn a_session_digest_derives_from_its_identifier_alone() {
        let first = SessionId::new([0u8; crate::entropy::IDENTIFIER_LENGTH]);
        let second = SessionId::new([1u8; crate::entropy::IDENTIFIER_LENGTH]);
        assert_eq!(SessionHash::from_id(&first), SessionHash::from_id(&first));
        assert_ne!(SessionHash::from_id(&first), SessionHash::from_id(&second));
        assert_ne!(
            SessionHash::from_id(&first).as_bytes().as_slice(),
            first.as_bytes().as_slice(),
            "the digest is not the identifier"
        );
        assert_eq!(
            SessionHash::from_encoded_id(&first.encode()),
            Some(SessionHash::from_id(&first))
        );
        assert_eq!(SessionHash::from_encoded_id(""), None);
        assert_eq!(SessionHash::from_encoded_id("short"), None);
        assert_eq!(
            SessionHash::from_encoded_id(&format!("{}=", first.encode().as_str())),
            None
        );
        // Non-canonical trailing bit on a 16-byte unpadded base64url string
        // must be refused.
        let encoded = first.encode();
        let non_canonical = format!("{}{}", &encoded[..ENCODED_SESSION_ID_LENGTH - 1], "E");
        assert_eq!(SessionHash::from_encoded_id(&non_canonical), None);
    }

    #[test]
    fn a_digest_is_its_own_value() {
        let bytes = [7u8; DIGEST_LENGTH];
        assert_eq!(
            SessionHash::from_bytes(bytes),
            SessionHash::from_bytes(bytes)
        );
        assert_ne!(
            CodeHash::from_bytes([1u8; DIGEST_LENGTH]),
            CodeHash::from_bytes([2u8; DIGEST_LENGTH])
        );
    }

    #[test]
    fn refresh_token_and_token_id_hashes_are_domain_separated() {
        let refresh = RefreshToken::new([0x42u8; crate::entropy::REFRESH_TOKEN_LENGTH]);
        let token_id = TokenId::from_bytes([0x42u8; IDENTIFIER_LENGTH]);
        let refresh_hash = TokenHash::from_refresh_token(&refresh);
        let access_hash = TokenHash::from_token_id(&token_id);
        assert_ne!(refresh_hash, access_hash);
        assert_ne!(refresh_hash.as_bytes(), refresh.as_bytes());
        assert_eq!(refresh_hash, TokenHash::from_refresh_token(&refresh));
        assert_eq!(access_hash, TokenHash::from_token_id(&token_id));
    }

    #[test]
    fn replay_jti_hashes_are_scoped_by_client_and_domain() {
        let c_ab = ClientIdentifier::parse_protocol("ab").unwrap();
        let c_a = ClientIdentifier::parse_protocol("a").unwrap();
        // Length prefix prevents ("ab", "c") from colliding with ("a", "bc").
        assert_ne!(
            ReplayJtiHash::for_client_assertion(&c_ab, "c"),
            ReplayJtiHash::for_client_assertion(&c_a, "bc")
        );
        let jkt = JwkThumbprint::parse("DOvxvJiAdIqVWIkFt5hDtCunXLF0BV4-JGv4f-ALSm0").unwrap();
        let client_same = ClientIdentifier::parse_protocol(jkt.as_str()).unwrap();
        assert_ne!(
            ReplayJtiHash::for_client_assertion(&client_same, "jti-1"),
            ReplayJtiHash::for_dpop_proof(&jkt, "jti-1")
        );
    }

    #[test]
    fn par_handle_hash_is_domain_separated_and_redacted() {
        let first = ParRequestUri::new([0x11u8; 32]);
        let second = ParRequestUri::new([0x22u8; 32]);
        let h1 = ParHandleHash::from_request_uri(&first);
        let h2 = ParHandleHash::from_request_uri(&second);
        assert_eq!(h1, ParHandleHash::from_request_uri(&first));
        assert_ne!(h1, h2);
        assert_ne!(h1.as_bytes(), first.as_bytes());
        let mut expected_input = Vec::from(PAR_REQUEST_URI_DOMAIN);
        expected_input.extend_from_slice(first.encode().as_bytes());
        assert_eq!(h1.as_bytes(), &carozo_crypto::sha256(&expected_input));
        assert_ne!(
            h1.as_bytes(),
            &carozo_crypto::sha256(first.encode().as_bytes())
        );
        assert_eq!(format!("{h1:?}"), "ParHandleHash(<redacted>)");
    }

    #[test]
    fn canonical_base64url_helpers_enforce_exact_length_and_canonical_bits() {
        let raw_16 = [0x5au8; 16];
        let enc_16 = URL_SAFE_NO_PAD.encode(raw_16);
        assert_eq!(decode_canonical_base64url::<16, 22>(&enc_16), Some(raw_16));
        assert_eq!(
            decode_canonical_base64url_secret::<16, 22>(&enc_16).as_deref(),
            Some(&raw_16)
        );
        // Flip a trailing padding bit in the 22nd character of an all-zero 16-byte input.
        let zeros_16 = URL_SAFE_NO_PAD.encode([0u8; 16]);
        let non_canonical_16 = format!("{}B", &zeros_16[..21]);
        assert_eq!(
            decode_canonical_base64url::<16, 22>(&non_canonical_16),
            None
        );
        assert!(decode_canonical_base64url_secret::<16, 22>(&non_canonical_16).is_none());

        let raw_25 = [0x3cu8; 25];
        let enc_25 = URL_SAFE_NO_PAD.encode(raw_25);
        assert_eq!(decode_canonical_base64url::<25, 34>(&enc_25), Some(raw_25));
        let zeros_25 = URL_SAFE_NO_PAD.encode([0u8; 25]);
        let non_canonical_25 = format!("{}B", &zeros_25[..33]);
        assert_eq!(
            decode_canonical_base64url::<25, 34>(&non_canonical_25),
            None
        );

        let raw_32 = [0xa5u8; 32];
        let enc_32 = URL_SAFE_NO_PAD.encode(raw_32);
        assert_eq!(decode_canonical_base64url::<32, 43>(&enc_32), Some(raw_32));
        assert_eq!(
            decode_canonical_base64url_secret::<32, 43>(&enc_32).as_deref(),
            Some(&raw_32)
        );
        let zeros_32 = URL_SAFE_NO_PAD.encode([0u8; 32]);
        let non_canonical_32 = format!("{}B", &zeros_32[..42]);
        assert_eq!(
            decode_canonical_base64url::<32, 43>(&non_canonical_32),
            None
        );
        assert!(decode_canonical_base64url_secret::<32, 43>(&non_canonical_32).is_none());
        assert_eq!(
            decode_canonical_base64url::<32, 43>(&format!("{enc_32}=")),
            None
        );
    }

    #[test]
    fn sha256_secret_hash_round_trips_verifies_and_redacts() {
        let hash = Sha256SecretHash::from_secret_bytes(b"high-entropy-secret");
        let encoded = hash.encode_verifier();
        assert_eq!(
            Sha256SecretHash::parse_verifier(&encoded),
            Some(hash.clone())
        );
        assert!(hash.verify(b"high-entropy-secret"));
        assert!(!hash.verify(b"wrong-secret"));
        assert_eq!(format!("{hash:?}"), "Sha256SecretHash(<redacted>)");
        assert_eq!(Sha256SecretHash::parse_verifier("plain$invalid"), None);
        assert_eq!(
            Sha256SecretHash::parse_verifier(&format!("{}=", encoded.as_str())),
            None
        );
    }
}
