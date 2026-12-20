//! Compact JOSE serialization and witness-enforced verification for first-party
//! tokens, client authentication assertions, and external federated assertions.
//!
//! # Security invariant
//!
//! Signing builds the JWS Signing Input once from validated domain types and
//! never re-serializes segments. Verification produces closed, unforgeable
//! witness structs separated by trust boundary: first-party tokens
//! ([`VerifiedAccessToken`], [`VerifiedIdToken`], and [`VerifiedIdTokenHint`]),
//! client authentication assertions ([`VerifiedClientAssertion`]), and external
//! federated assertions ([`VerifiedExternalAssertion`] and
//! [`VerifiedIdJagAssertion`]). Every witness exposes its claims only after
//! signature verification, header checks, issuer matching, and purpose-specific
//! claim validation succeed.

mod client_assertion;
mod external;
mod first_party;
#[cfg(test)]
mod tests;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::fault::Fault;
use crate::issuer::Issuer;
use crate::key::Algorithm;

pub use client_assertion::VerifiedClientAssertion;
pub(crate) use client_assertion::extract_unverified_client_assertion_subject;
pub use external::{ExternalAssertionError, VerifiedExternalAssertion, VerifiedIdJagAssertion};
pub(crate) use external::{
    IdJagClaims, extract_unverified_external_issuer, extract_unverified_typ_is_id_jag,
    id_jag_signing_input,
};
pub(crate) use first_party::{
    AccessTokenClaims, IdTokenClaims, access_token_signing_input, id_token_signing_input,
};
pub use first_party::{VerifiedAccessToken, VerifiedIdToken, VerifiedIdTokenHint};

/// Maximum accepted compact JWT length, in bytes.
///
/// Sized at 16 KiB so `ML-DSA-87` DPoP proofs (carrying an embedded `AKP` JWK
/// in the header and a 6,170-byte base64url signature) parse cleanly while
/// bounding attacker-controlled input.
const MAX_TOKEN_BYTES: usize = 16_384;

/// Maximum accepted single base64url segment length, in bytes.
///
/// Sized at 8 KiB to accommodate `ML-DSA-87` signatures (6,170 characters) and
/// `ML-DSA-87` DPoP headers (approximately 4,820 characters) while bounding
/// decode memory.
const MAX_SEGMENT_BYTES: usize = 8_192;

/// Header parameters that embed key material or alter JWS processing and must
/// never appear on tokens verified by this server.
const FORBIDDEN_HEADER_MEMBERS: [&str; 6] = ["jwk", "jku", "x5u", "x5c", "crit", "b64"];

/// The media type that RFC 9068 section 2.2 requires in access-token `typ`.
pub(super) const ACCESS_TOKEN_TYPE: &str = "at+jwt";

/// The media type emitted in OpenID Connect ID token `typ` headers.
pub(super) const ID_TOKEN_TYPE: &str = "JWT";

/// The explicit media type that RFC 10070 section 4 recommends for
/// `private_key_jwt` client authentication assertions.
pub const CLIENT_ASSERTION_TYPE_HEADER: &str = "client-authentication+jwt";

/// The explicit media type for Identity Assertion Authorization Grant (ID-JAG)
/// JWT assertions.
pub const ID_JAG_TYPE_HEADER: &str = "oauth-id-jag+jwt";

/// Maximum accepted remaining lifetime (`exp - now`) or validity span
/// (`exp - iat`) of a `private_key_jwt` client assertion, in seconds.
pub const MAX_CLIENT_ASSERTION_LIFETIME_SECS: u64 = 300;

/// Maximum accepted `jti` byte length on a `private_key_jwt` client assertion
/// or external assertion.
const MAX_CLIENT_ASSERTION_JTI_BYTES: usize = 128;

/// The reason a compact JWT failed verification.
///
/// # Security invariant
///
/// Every variant is a closed unit enum carrying zero untrusted token bytes, so
/// error values cannot leak raw claims or headers into diagnostics.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TokenVerificationError {
    /// The compact serialization, length bound, or base64url encoding is invalid.
    #[error("the compact token is malformed")]
    Malformed,
    /// The protected header contains a forbidden parameter (`jwk`, `jku`, `x5u`, `x5c`, `crit`, or `b64`).
    #[error("the token header contains a forbidden parameter")]
    ForbiddenHeader,
    /// The protected header names an unsupported or forbidden algorithm.
    #[error("the token algorithm is unsupported")]
    UnsupportedAlgorithm,
    /// The protected header `typ` does not match the expected token purpose.
    #[error("the token type header does not match the expected token kind")]
    WrongTokenType,
    /// The header `kid` does not match any published key for the algorithm.
    #[error("the token key identifier is unknown")]
    UnknownKey,
    /// The cryptographic signature did not verify over the received octets.
    #[error("the token signature failed verification")]
    SignatureInvalid,
    /// The `iss` claim does not equal the expected issuer.
    #[error("the token issuer does not match")]
    IssuerMismatch,
    /// The `aud` claim does not contain the expected audience or client.
    #[error("the token audience does not match")]
    AudienceMismatch,
    /// The `azp` claim is missing for a multi-audience ID token or mismatches `client_id`.
    #[error("the token authorized party does not match")]
    AuthorizedPartyMismatch,
    /// The token has reached or passed its `exp` instant.
    #[error("the token has expired")]
    Expired,
    /// The `nonce` claim does not match the expected authentication request nonce.
    #[error("the token nonce does not match")]
    NonceMismatch,
    /// The `at_hash` claim does not match the paired access token.
    #[error("the token access token hash does not match")]
    AccessTokenHashMismatch,
    /// Required claims are absent, duplicated, or structurally invalid.
    #[error("the token claims are malformed")]
    MalformedClaims,
}

/// The members of a JWS Protected Header.
#[derive(Serialize)]
pub(super) struct Header<'a> {
    pub(super) alg: &'a str,
    pub(super) typ: &'a str,
    pub(super) kid: &'a str,
}

/// Computes the OpenID Connect Core 1.0 section 3.1.3.6 `at_hash` claim value
/// for `access_token` under `algorithm`.
///
/// # Security invariant
///
/// Uses SHA-256 (left-most 128 bits) for `ES256`, SHA-384 (left-most 192 bits)
/// for `ES384`, SHA-512 (left-most 256 bits) for `Ed25519`, and SHAKE256
/// (left-most 256 bits of a 512-bit output) for `ML-DSA-44`, `ML-DSA-65`, and
/// `ML-DSA-87`, encoded as unpadded base64url with zero ambient state.
#[must_use]
pub fn compute_at_hash(algorithm: Algorithm, access_token: &str) -> String {
    match algorithm {
        Algorithm::Es256 => {
            let digest = carozo_crypto::sha256(access_token.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..16])
        }
        Algorithm::Es384 => {
            let digest = carozo_crypto::sha384(access_token.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..24])
        }
        Algorithm::Ed25519 => {
            let digest = carozo_crypto::sha512(access_token.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..32])
        }
        Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
            let digest = carozo_crypto::shake256_32(access_token.as_bytes());
            URL_SAFE_NO_PAD.encode(digest)
        }
    }
}

/// Serializes a JWS header and claims object into an unpadded base64url
/// `<header>.<payload>` signing input.
pub(super) fn encode_signing_input<H: Serialize, C: Serialize>(
    header: &H,
    claims: &C,
    header_err: &'static str,
    claims_err: &'static str,
) -> Result<String, Fault> {
    let header_bytes = serde_json::to_vec(header).map_err(|_| Fault::invariant(header_err))?;
    let claims_bytes = serde_json::to_vec(claims).map_err(|_| Fault::invariant(claims_err))?;
    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_bytes),
        URL_SAFE_NO_PAD.encode(claims_bytes)
    ))
}

/// Reports whether a decoded JWS Protected Header contains any forbidden
/// parameter (`jwk`, `jku`, `x5u`, `x5c`, `crit`, or `b64`).
pub(super) fn has_forbidden_header_member(header: &Map<String, Value>) -> bool {
    FORBIDDEN_HEADER_MEMBERS
        .iter()
        .any(|forbidden| header.contains_key(*forbidden))
}

/// Splits and decodes a bounded 3-segment compact JWS into its raw header,
/// payload, and signature bytes.
pub(crate) type DecodedJws<'a> = (&'a str, &'a str, Vec<u8>, Vec<u8>, Vec<u8>);

/// Splits a bounded compact JWS into its three canonical unpadded base64url
/// segments and returns the raw header, payload, and signature byte slices.
pub(crate) fn split_and_decode_compact_jws(
    compact: &str,
) -> Result<DecodedJws<'_>, TokenVerificationError> {
    if compact.is_empty() || compact.len() > MAX_TOKEN_BYTES {
        return Err(TokenVerificationError::Malformed);
    }
    let mut parts = compact.split('.');
    let header_b64 = parts.next().ok_or(TokenVerificationError::Malformed)?;
    let payload_b64 = parts.next().ok_or(TokenVerificationError::Malformed)?;
    let sig_b64 = parts.next().ok_or(TokenVerificationError::Malformed)?;
    if parts.next().is_some() {
        return Err(TokenVerificationError::Malformed);
    }

    let header_bytes =
        decode_canonical_segment(header_b64).ok_or(TokenVerificationError::Malformed)?;
    let payload_bytes =
        decode_canonical_segment(payload_b64).ok_or(TokenVerificationError::Malformed)?;
    let sig_bytes = decode_canonical_segment(sig_b64).ok_or(TokenVerificationError::Malformed)?;
    Ok((
        header_b64,
        payload_b64,
        header_bytes,
        payload_bytes,
        sig_bytes,
    ))
}

/// Enforces RFC 10070 section 4: the assertion must contain the authorization
/// server issuer identifier as its sole `aud` value.
pub(super) fn matches_sole_issuer_audience(value: &Value, expected_issuer: &Issuer) -> bool {
    match value {
        Value::String(one) => one == expected_issuer.as_str(),
        Value::Array(items) => {
            items.len() == 1
                && items[0]
                    .as_str()
                    .is_some_and(|one| one == expected_issuer.as_str())
        }
        _ => false,
    }
}

/// Validates a non-empty bounded printable ASCII `jti` claim with no
/// whitespace or control characters.
pub(super) fn is_valid_client_assertion_jti(jti: &str) -> bool {
    !jti.is_empty()
        && jti.len() <= MAX_CLIENT_ASSERTION_JTI_BYTES
        && jti.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Parses an ID token or external assertion `aud` claim (single non-empty
/// string or non-empty array of strings).
pub(super) fn parse_id_token_audiences(
    value: &Value,
) -> Result<Vec<String>, TokenVerificationError> {
    match value {
        Value::String(one) if !one.is_empty() => Ok(vec![one.clone()]),
        Value::Array(items) if !items.is_empty() => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or(TokenVerificationError::AudienceMismatch)?;
                out.push(s.to_owned());
            }
            Ok(out)
        }
        _ => Err(TokenVerificationError::AudienceMismatch),
    }
}

/// Decodes one bounded canonical unpadded base64url segment.
fn decode_canonical_segment(segment: &str) -> Option<Vec<u8>> {
    if segment.is_empty() || segment.len() > MAX_SEGMENT_BYTES {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(segment).ok()?;
    if URL_SAFE_NO_PAD.encode(&decoded) != segment {
        return None;
    }
    Some(decoded)
}
