//! OAuth 2.0 Demonstrating Proof of Possession (DPoP) proof verification and
//! stateless HMAC-SHA256 `DPoP-Nonce` rotation (RFC 9449).
//!
//! # Security invariant
//!
//! Proof verification produces a closed, unforgeable [`VerifiedDpopProof`]
//! witness struct whose fields remain private and are readable only after
//! structural, JWK, cryptographic signature, `htm`, `htu`, `iat`, `nonce`,
//! `ath`, and thumbprint checks succeed. Nonces bind the issuer identifier,
//! time bucket, and endpoint surface (`AuthorizationServer` or
//! `ResourceServer`) under a zeroized 256-bit HMAC-SHA256 key so nonces cannot
//! cross between authorization-server and resource-server surfaces.

use core::fmt;
use core::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

use crate::audit::{AuditEvent, AuditTrail};
use crate::digest::{ReplayJtiHash, decode_canonical_base64url, decode_canonical_base64url_secret};
use crate::fault::Fault;
use crate::grant::{ReplayJtiKind, ReplayOutcome};
use crate::issuer::{Endpoint, Issuer};
use crate::json_strict::parse_unique_json_object;
use crate::jwt::split_and_decode_compact_jws;
use crate::key::{Algorithm, JwkThumbprint, PublicKeyMaterial};
use crate::policy::Policy;
use crate::port::ReplayStore;
use crate::time::{Lifetime, Timestamp, from_numeric_date};
use crate::uri;

/// Exact byte length of a [`DpopNonceKey`].
pub const DPOP_NONCE_KEY_BYTES: usize = 32;

/// Exact canonical unpadded base64url character length of a [`DpopNonceKey`].
pub const DPOP_NONCE_KEY_ENCODED_LEN: usize = 43;

/// Exact byte length of a decoded stateless [`DpopNonce`] payload: 8-byte
/// big-endian bucket index, 1-byte surface tag, and 16-byte truncated
/// HMAC-SHA256 tag.
const DPOP_NONCE_RAW_BYTES: usize = 25;

/// Exact canonical unpadded base64url character length of a [`DpopNonce`].
pub const DPOP_NONCE_ENCODED_LEN: usize = 34;

/// Domain separation prefix hashed into every stateless `DPoP-Nonce` MAC.
const DPOP_NONCE_MAC_PREFIX: &[u8] = b"carozo-dpop-nonce\0";

/// Exact `typ` header value required by RFC 9449 section 4.2.
pub const DPOP_PROOF_TYPE_HEADER: &str = "dpop+jwt";

/// Maximum accepted `jti` byte length on a DPoP proof.
const MAX_DPOP_JTI_BYTES: usize = 128;

/// Maximum accepted future skew for DPoP proof `iat`, in milliseconds.
const MAX_FUTURE_IAT_SKEW_MS: i64 = 60_000;

/// Minimum `iat` age window when nonce lifetime is shorter than 60 seconds,
/// in milliseconds.
const MIN_IAT_AGE_WINDOW_MS: u64 = 60_000;

/// Minimum bucket width in seconds for stateless `DPoP-Nonce` rotation.
const MIN_NONCE_BUCKET_SECONDS: u64 = 10;

/// Protected header parameters forbidden in DPoP proofs because they reference
/// external keys or alter JWS framing.
const FORBIDDEN_DPOP_HEADERS: [&str; 5] = ["jku", "x5u", "x5c", "crit", "b64"];

/// A 256-bit secret key that authenticates stateless HMAC-SHA256 `DPoP-Nonce`
/// tokens.
///
/// # Security invariant
///
/// The key material is redacted in [`fmt::Debug`] and overwritten with zero
/// bytes on drop. Parsing requires canonical 43-character unpadded base64url
/// encoding of exactly 32 bytes so truncated or padded files are refused.
#[derive(Clone, PartialEq, Eq)]
pub struct DpopNonceKey([u8; DPOP_NONCE_KEY_BYTES]);

impl DpopNonceKey {
    /// Constructs a nonce key directly from 32 secret bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DPOP_NONCE_KEY_BYTES]) -> DpopNonceKey {
        DpopNonceKey(bytes)
    }

    /// Parses a canonical 43-character unpadded base64url encoding of 32 bytes.
    ///
    /// # Error Conditions
    ///
    /// Returns [`DpopNonceKeyError::Malformed`] when the text is not a
    /// canonical 43-character unpadded base64url string encoding 32 bytes.
    pub fn parse_base64url(encoded: &str) -> Result<DpopNonceKey, DpopNonceKeyError> {
        let bytes = decode_canonical_base64url_secret::<
            DPOP_NONCE_KEY_BYTES,
            DPOP_NONCE_KEY_ENCODED_LEN,
        >(encoded)
        .ok_or(DpopNonceKeyError::Malformed)?;
        Ok(DpopNonceKey(*bytes))
    }

    /// Encodes the 32-byte key as canonical 43-character unpadded base64url
    /// inside a zeroizing buffer.
    ///
    /// # Security invariant
    ///
    /// Wraps the encoded key in [`Zeroizing`] so the serialized key erases
    /// itself from memory on drop.
    #[must_use]
    pub fn encode_base64url(&self) -> Zeroizing<String> {
        let mut encoded = Zeroizing::new(String::with_capacity(DPOP_NONCE_KEY_ENCODED_LEN));
        URL_SAFE_NO_PAD.encode_string(self.0, &mut encoded);
        encoded
    }

    /// Returns the raw 32-byte key slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DPOP_NONCE_KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for DpopNonceKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DpopNonceKey(<redacted>)")
    }
}

impl Drop for DpopNonceKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The reason a serialized [`DpopNonceKey`] was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum DpopNonceKeyError {
    /// The input is not a canonical 43-character unpadded base64url key.
    #[error("the DPoP nonce secret must be a canonical 43-character base64url 32-byte key")]
    Malformed,
}

/// The endpoint surface bound into a stateless `DPoP-Nonce` MAC.
///
/// # Security invariant
///
/// RFC 9449 section 9 requires authorization-server nonces and resource-server
/// nonces to remain distinct. Encoding the surface discriminant byte inside
/// both the wire token and the HMAC-SHA256 input makes cross-surface nonce
/// replay cryptographically rejected.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(u8)]
pub enum DpopNonceSurface {
    /// Authorization server endpoints (`/oauth2/token` and `/oauth2/par`).
    AuthorizationServer = 0x01,
    /// Resource server endpoints (`/oauth2/userinfo`).
    ResourceServer = 0x02,
}

impl DpopNonceSurface {
    /// Returns the wire discriminant byte for this surface.
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }
}

/// A validated stateless HMAC-SHA256 `DPoP-Nonce` header value.
///
/// # Security invariant
///
/// Always contains exactly 34 ASCII base64url characters (valid RFC 9449
/// section 8.1 `1*NQCHAR`), so it cannot inject HTTP header delimiters or
/// control bytes.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct DpopNonce(String);

impl DpopNonce {
    /// Returns the ASCII nonce string ready for the `DPoP-Nonce` HTTP header.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DpopNonce {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Computes the stateless `DPoP-Nonce` bucket duration in seconds from the
/// configured nonce lifetime.
///
/// # Security invariant
///
/// Divides the configured nonce lifetime by two with a floor of 10 seconds so
/// accepting the current and immediately previous buckets yields one smooth
/// sliding acceptance window without sudden boundary drops.
#[must_use]
pub const fn nonce_bucket_seconds(nonce_lifetime: Lifetime) -> u64 {
    let half = (nonce_lifetime.as_millis() / 1_000) / 2;
    if half < MIN_NONCE_BUCKET_SECONDS {
        MIN_NONCE_BUCKET_SECONDS
    } else {
        half
    }
}

/// Mints the current stateless HMAC-SHA256 `DPoP-Nonce` for `issuer` and
/// `surface` at instant `now`.
///
/// # Security invariant
///
/// Computes `HMAC-SHA256(key, "carozo-dpop-nonce\0" || issuer || surface || bucket)`
/// and encodes `bucket || surface || mac[..16]` as 34-character unpadded
/// base64url. Produces zero mutable server state and isolates authorization
/// server and resource server nonces.
#[must_use]
pub fn mint_nonce(
    key: &DpopNonceKey,
    issuer: &Issuer,
    surface: DpopNonceSurface,
    now: Timestamp,
    bucket_seconds: u64,
) -> DpopNonce {
    let width = bucket_seconds.max(1);
    let bucket = current_bucket(now, width);
    let mac = compute_nonce_mac(key, issuer, surface, bucket);
    let mut raw = [0_u8; DPOP_NONCE_RAW_BYTES];
    raw[..8].copy_from_slice(&bucket.to_be_bytes());
    raw[8] = surface.tag();
    raw[9..DPOP_NONCE_RAW_BYTES].copy_from_slice(&mac[..16]);
    DpopNonce(URL_SAFE_NO_PAD.encode(raw))
}

/// Verifies a presented `DPoP-Nonce` claim against `key`, `issuer`, `surface`,
/// and `now`.
///
/// # Security invariant
///
/// Enforces canonical 34-character unpadded base64url encoding, exact surface
/// tag equality, bucket membership in `{current_bucket, current_bucket - 1}`,
/// and constant-time comparison of the 128-bit truncated HMAC-SHA256 tag.
#[must_use]
pub fn verify_nonce(
    presented: &str,
    key: &DpopNonceKey,
    issuer: &Issuer,
    surface: DpopNonceSurface,
    now: Timestamp,
    bucket_seconds: u64,
) -> bool {
    let Some(raw) =
        decode_canonical_base64url::<DPOP_NONCE_RAW_BYTES, DPOP_NONCE_ENCODED_LEN>(presented)
    else {
        return false;
    };
    if raw[8] != surface.tag() {
        return false;
    }
    let mut bucket_bytes = [0_u8; 8];
    bucket_bytes.copy_from_slice(&raw[..8]);
    let bucket = u64::from_be_bytes(bucket_bytes);
    let width = bucket_seconds.max(1);
    let current = current_bucket(now, width);
    if bucket != current && bucket.saturating_add(1) != current {
        return false;
    }
    let expected = compute_nonce_mac(key, issuer, surface, bucket);
    bool::from(raw[9..DPOP_NONCE_RAW_BYTES].ct_eq(&expected[..16]))
}

fn current_bucket(now: Timestamp, bucket_seconds: u64) -> u64 {
    let seconds = u64::try_from(now.as_millis() / 1_000).unwrap_or(0);
    seconds / bucket_seconds
}

fn compute_nonce_mac(
    key: &DpopNonceKey,
    issuer: &Issuer,
    surface: DpopNonceSurface,
    bucket: u64,
) -> [u8; 32] {
    let surface_tag = [surface.tag()];
    let bucket_bytes = bucket.to_be_bytes();
    carozo_crypto::hmac_sha256_chunks(
        key.as_bytes(),
        &[
            DPOP_NONCE_MAC_PREFIX,
            issuer.as_str().as_bytes(),
            &surface_tag,
            &bucket_bytes,
        ],
    )
}

/// Closed HTTP method enum carried in DPoP proof `htm` claims.
///
/// # Security invariant
///
/// Restricts `htm` matching to registered uppercase HTTP methods so untrusted
/// method text never drives comparison logic.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum DpopHttpMethod {
    /// HTTP `GET`.
    Get,
    /// HTTP `POST`.
    Post,
    /// HTTP `PUT`.
    Put,
    /// HTTP `DELETE`.
    Delete,
    /// HTTP `PATCH`.
    Patch,
    /// HTTP `HEAD`.
    Head,
}

impl DpopHttpMethod {
    /// Returns the uppercase HTTP method token required in RFC 9449 `htm`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            DpopHttpMethod::Get => "GET",
            DpopHttpMethod::Post => "POST",
            DpopHttpMethod::Put => "PUT",
            DpopHttpMethod::Delete => "DELETE",
            DpopHttpMethod::Patch => "PATCH",
            DpopHttpMethod::Head => "HEAD",
        }
    }
}

impl fmt::Display for DpopHttpMethod {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The reason a DPoP proof JWT failed RFC 9449 verification.
///
/// # Security invariant
///
/// Every variant is a closed unit enum carrying zero untrusted proof bytes, so
/// diagnostics and HTTP responses cannot reflect raw attacker input.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DpopVerificationError {
    /// The compact JWS framing, size bound, base64url encoding, or JSON header
    /// is malformed.
    #[error("the DPoP proof is malformed")]
    Malformed,
    /// The protected header carries a forbidden parameter (`jku`, `x5u`, `x5c`,
    /// `crit`, or `b64`).
    #[error("the DPoP proof header contains a forbidden parameter")]
    ForbiddenHeader,
    /// The protected header names an unsupported or forbidden algorithm.
    #[error("the DPoP proof algorithm is unsupported")]
    UnsupportedAlgorithm,
    /// The protected header `typ` does not equal `dpop+jwt`.
    #[error("the DPoP proof type header is invalid")]
    WrongTokenType,
    /// The embedded `jwk` header is missing, contains a private key member,
    /// disagrees with `alg`, or fails curve validation.
    #[error("the DPoP proof public key is invalid")]
    InvalidPublicKey,
    /// The JWS signature did not verify under the embedded public key.
    #[error("the DPoP proof signature failed verification")]
    SignatureInvalid,
    /// The `htm` claim does not match the expected HTTP method.
    #[error("the DPoP proof HTTP method does not match")]
    MethodMismatch,
    /// The `htu` claim contains a query or fragment, fails normalization, or
    /// does not match the expected endpoint URI.
    #[error("the DPoP proof target URI does not match")]
    UriMismatch,
    /// The `iat` claim lies outside the accepted freshness window.
    #[error("the DPoP proof timestamp is stale or too far in the future")]
    StaleOrFutureIat,
    /// The `ath` claim is missing or does not match the SHA-256 digest of the
    /// presented access token.
    #[error("the DPoP proof access token hash does not match")]
    AccessTokenHashMismatch,
    /// The embedded public key thumbprint does not match the token `cnf.jkt`.
    #[error("the DPoP proof key thumbprint does not match the bound key")]
    ThumbprintMismatch,
    /// A valid server-issued `DPoP-Nonce` is required or the presented nonce
    /// has expired or belongs to another surface.
    #[error("a fresh DPoP nonce is required")]
    UseDpopNonce,
    /// Required claims (`jti`, `htm`, `htu`, or `iat`) are missing, duplicated,
    /// or structurally invalid.
    #[error("the DPoP proof claims are malformed")]
    MalformedClaims,
}

/// Borrowed deployment policy and clock parameters shared across DPoP proof
/// verification calls.
///
/// # Security invariant
///
/// Bundles the configured issuer, stateless HMAC-SHA256 nonce key, nonce
/// enforcement policy, and explicit decision timestamp into one borrowed value
/// so callers cannot omit a required temporal or domain-binding input.
#[derive(Clone, Copy, Debug)]
pub struct DpopVerificationContext<'a> {
    /// Configured issuer identifier bound into stateless `DPoP-Nonce` MACs.
    pub issuer: &'a Issuer,
    /// Secret 256-bit HMAC-SHA256 key authenticating stateless `DPoP-Nonce`
    /// tokens.
    pub nonce_key: &'a DpopNonceKey,
    /// Whether a valid server-issued `DPoP-Nonce` claim is required.
    pub require_nonce: bool,
    /// Configured lifetime governing `DPoP-Nonce` rotation and proof freshness.
    pub nonce_lifetime: Lifetime,
    /// Explicit instant at which proof freshness and nonce buckets are
    /// evaluated.
    pub now: Timestamp,
}

impl<'a> DpopVerificationContext<'a> {
    /// Builds a verification context from deployment `issuer`, `policy`,
    /// `nonce_key`, and `now`.
    ///
    /// # Security invariant
    ///
    /// Reads nonce enforcement and nonce lifetime directly from the validated
    /// deployment [`Policy`], ensuring uniform enforcement across authorization
    /// server and resource server endpoints.
    #[must_use]
    pub const fn from_policy(
        issuer: &'a Issuer,
        policy: &'a Policy,
        nonce_key: &'a DpopNonceKey,
        now: Timestamp,
    ) -> DpopVerificationContext<'a> {
        DpopVerificationContext {
            issuer,
            nonce_key,
            require_nonce: policy.dpop_require_nonce(),
            nonce_lifetime: policy.dpop_nonce_lifetime(),
            now,
        }
    }
}

/// Unforgeable witness proving that a compact `dpop+jwt` proof passed all
/// mandatory RFC 9449 section 4.3 checks.
///
/// # Security invariant
///
/// Every field is private and construction occurs only through
/// [`VerifiedDpopProof::verify_for_as`] or
/// [`VerifiedDpopProof::verify_for_resource`]. Downstream protocol code can
/// therefore rely on signature validity, embedded public key validation, exact
/// `htm` and normalized `htu` matching, bounded `iat`, server `DPoP-Nonce`
/// enforcement, and (for resource-server proofs) constant-time `ath` and
/// thumbprint equality.
///
/// ```compile_fail,E0451
/// # use carozo::VerifiedDpopProof;
/// // Witness structs cannot be forged via struct literals outside `carozo`.
/// let _forged = VerifiedDpopProof {
///     jkt: unreachable!(),
///     jti: unreachable!(),
///     htm: unreachable!(),
///     htu: unreachable!(),
///     iat: unreachable!(),
///     ath: unreachable!(),
///     nonce: unreachable!(),
///     algorithm: unreachable!(),
/// };
/// ```
///
/// ```compile_fail,E0308
/// # use carozo::{VerifiedAccessToken, VerifiedDpopProof};
/// fn accept_access_token(_token: VerifiedAccessToken) {}
/// fn misuse(proof: VerifiedDpopProof) {
///     // A DPoP proof witness cannot stand for an access token witness.
///     accept_access_token(proof);
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDpopProof {
    jkt: JwkThumbprint,
    jti: String,
    htm: DpopHttpMethod,
    htu: String,
    iat: Timestamp,
    ath: Option<String>,
    nonce: Option<String>,
    algorithm: Algorithm,
}

impl VerifiedDpopProof {
    /// Verifies a compact `dpop+jwt` proof sent to an authorization server
    /// endpoint (`/oauth2/token` or `/oauth2/par`).
    ///
    /// # Security invariant
    ///
    /// Enforces every RFC 9449 section 4.3 check with surface
    /// [`DpopNonceSurface::AuthorizationServer`]. Callers must still atomically
    /// consume `(proof.jkt(), proof.jti())` in the replay store before
    /// accepting the request.
    ///
    /// # Error Conditions
    ///
    /// Returns [`DpopVerificationError::UseDpopNonce`] when a fresh server
    /// nonce is required, or another [`DpopVerificationError`] variant when any
    /// structural, cryptographic, or claim rule fails.
    pub fn verify_for_as(
        compact: &str,
        expected_htm: DpopHttpMethod,
        expected_htu: &str,
        context: &DpopVerificationContext<'_>,
    ) -> Result<VerifiedDpopProof, DpopVerificationError> {
        verify_dpop_proof_internal(
            compact,
            expected_htm,
            expected_htu,
            None,
            DpopNonceSurface::AuthorizationServer,
            context,
        )
    }

    /// Verifies a compact `dpop+jwt` proof sent with a DPoP-bound access token
    /// to a resource server endpoint (`/oauth2/userinfo`).
    ///
    /// # Security invariant
    ///
    /// Enforces every RFC 9449 section 4.3 check with surface
    /// [`DpopNonceSurface::ResourceServer`], constant-time `ath` verification
    /// against `access_token`, and exact equality between the embedded public
    /// key thumbprint and `expected_jkt`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`DpopVerificationError::UseDpopNonce`] when a fresh resource
    /// server nonce is required, or another [`DpopVerificationError`] variant
    /// when any structural, cryptographic, thumbprint, or `ath` rule fails.
    pub fn verify_for_resource(
        compact: &str,
        expected_htm: DpopHttpMethod,
        expected_htu: &str,
        access_token: &str,
        expected_jkt: &JwkThumbprint,
        context: &DpopVerificationContext<'_>,
    ) -> Result<VerifiedDpopProof, DpopVerificationError> {
        verify_dpop_proof_internal(
            compact,
            expected_htm,
            expected_htu,
            Some((access_token, expected_jkt)),
            DpopNonceSurface::ResourceServer,
            context,
        )
    }

    /// Returns the canonical RFC 7638 SHA-256 JWK thumbprint of the verified
    /// proof key.
    #[must_use]
    pub fn jkt(&self) -> &JwkThumbprint {
        &self.jkt
    }

    /// Returns the verified single-use proof identifier (`jti`).
    #[must_use]
    pub fn jti(&self) -> &str {
        &self.jti
    }

    /// Returns the verified HTTP method (`htm`).
    #[must_use]
    pub const fn htm(&self) -> DpopHttpMethod {
        self.htm
    }

    /// Returns the verified normalized target URI (`htu`).
    #[must_use]
    pub fn htu(&self) -> &str {
        &self.htu
    }

    /// Returns the verified proof issuance instant (`iat`).
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.iat
    }

    /// Returns the verified `ath` claim when present.
    #[must_use]
    pub fn ath(&self) -> Option<&str> {
        self.ath.as_deref()
    }

    /// Returns the verified `nonce` claim when present.
    #[must_use]
    pub fn nonce(&self) -> Option<&str> {
        self.nonce.as_deref()
    }

    /// Returns the verified signature algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

/// Computes the RFC 9449 section 4.2 `ath` claim value for `access_token`:
/// canonical unpadded base64url encoding of `SHA-256(ASCII(access_token))`.
///
/// # Security invariant
///
/// Pure deterministic hash over raw token bytes with zero ambient state.
#[must_use]
pub fn compute_ath(access_token: &str) -> String {
    let digest = carozo_crypto::sha256(access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Target endpoint surface and optional resource-server binding for
/// [`verify_and_consume_proof`].
pub(crate) enum DpopEndpoint<'a> {
    /// Authorization server endpoint (such as `/oauth2/token` or
    /// `/oauth2/par`).
    AuthorizationServer {
        /// Canonical protocol endpoint target.
        endpoint: Endpoint,
    },
    /// Resource server endpoint (such as `/oauth2/userinfo`) bound to an
    /// access token and expected JWK thumbprint.
    ResourceServer {
        /// Canonical protocol endpoint target.
        endpoint: Endpoint,
        /// Compact access token presented in `Authorization: DPoP`.
        access_token: &'a str,
        /// Expected `cnf.jkt` thumbprint bound to the access token.
        expected_jkt: &'a JwkThumbprint,
    },
}

/// Outcome of verifying one DPoP proof and atomically consuming its replay
/// identifier in [`ReplayStore`].
pub(crate) enum DpopCheckOutcome {
    /// The proof verified and its `(jkt, jti)` replay digest was newly
    /// recorded.
    Accepted {
        /// Verified proof key thumbprint.
        jkt: JwkThumbprint,
        /// Proactive fresh `DPoP-Nonce` minted for the same surface.
        fresh_nonce: DpopNonce,
    },
    /// A fresh `DPoP-Nonce` retry challenge is required on this surface.
    UseDpopNonce(DpopNonce),
    /// The proof failed structural, cryptographic, claim, or replay checks.
    InvalidProof,
}

/// Outcome of checking an optional authorization-server `DPoP` header.
pub(crate) enum AsDpopOutcome {
    /// No `DPoP` header was presented on the request.
    Absent,
    /// The proof verified and its `(jkt, jti)` replay digest was newly
    /// recorded.
    Accepted {
        /// Verified proof key thumbprint.
        jkt: JwkThumbprint,
        /// Proactive fresh `DPoP-Nonce` minted for the authorization server
        /// surface.
        fresh_nonce: DpopNonce,
    },
    /// A fresh `DPoP-Nonce` retry challenge is required on the authorization
    /// server surface.
    UseDpopNonce(DpopNonce),
    /// The proof failed structural, cryptographic, claim, or replay checks.
    InvalidProof,
}

/// Verifies a presented DPoP proof for either an authorization server or
/// resource server surface, atomically consumes its single-use `(jkt, jti)`
/// replay digest in `replay`, emits the corresponding audit event on failure,
/// and mints a fresh `DPoP-Nonce` on the same surface.
///
/// # Security invariant
///
/// Enforces one uniform replay expiry window
/// (`nonce_lifetime.max(MIN_IAT_AGE_WINDOW_MS)`) across authorization server
/// and resource server endpoints, and isolates `AuthorizationServer` and
/// `ResourceServer` nonce surfaces per RFC 9449 section 9.
pub(crate) async fn verify_and_consume_proof(
    compact: &str,
    expected_htm: DpopHttpMethod,
    htu_origin: &Issuer,
    endpoint: DpopEndpoint<'_>,
    context: &DpopVerificationContext<'_>,
    replay: &dyn ReplayStore,
    audit: &mut AuditTrail,
) -> Result<DpopCheckOutcome, Fault> {
    let (surface, target_endpoint, resource_binding) = match endpoint {
        DpopEndpoint::AuthorizationServer { endpoint } => {
            (DpopNonceSurface::AuthorizationServer, endpoint, None)
        }
        DpopEndpoint::ResourceServer {
            endpoint,
            access_token,
            expected_jkt,
        } => (
            DpopNonceSurface::ResourceServer,
            endpoint,
            Some((access_token, expected_jkt)),
        ),
    };
    let expected_htu = htu_origin.endpoint_url(target_endpoint);
    let bucket_seconds = nonce_bucket_seconds(context.nonce_lifetime);

    let proof = match verify_dpop_proof_internal(
        compact,
        expected_htm,
        &expected_htu,
        resource_binding,
        surface,
        context,
    ) {
        Ok(proof) => proof,
        Err(DpopVerificationError::UseDpopNonce) => {
            audit.push(AuditEvent::dpop_nonce_required());
            let fresh_nonce = mint_nonce(
                context.nonce_key,
                context.issuer,
                surface,
                context.now,
                bucket_seconds,
            );
            return Ok(DpopCheckOutcome::UseDpopNonce(fresh_nonce));
        }
        Err(_) => {
            audit.push(AuditEvent::dpop_proof_rejected());
            return Ok(DpopCheckOutcome::InvalidProof);
        }
    };

    let replay_window_ms = context
        .nonce_lifetime
        .as_millis()
        .max(MIN_IAT_AGE_WINDOW_MS);
    let replay_span_ms = replay_window_ms.checked_add(1_000).ok_or(Fault::invariant(
        "the DPoP proof replay window leaves the representable range",
    ))?;
    let replay_anchor = if proof.issued_at().as_millis() > context.now.as_millis() {
        proof.issued_at()
    } else {
        context.now
    };
    let replay_expires_at = replay_anchor
        .checked_add(Lifetime::from_millis(replay_span_ms))
        .ok_or(Fault::invariant(
            "the DPoP proof replay expiry leaves the representable range",
        ))?;
    let jti_digest = ReplayJtiHash::for_dpop_proof(proof.jkt(), proof.jti());
    match replay
        .consume_replay_jti(
            ReplayJtiKind::DpopProof,
            jti_digest,
            context.now,
            replay_expires_at,
        )
        .await
        .map_err(|_| Fault::unavailable("replay_store"))?
    {
        ReplayOutcome::Accepted => {}
        ReplayOutcome::Replayed => {
            audit.push(AuditEvent::dpop_proof_replayed());
            return Ok(DpopCheckOutcome::InvalidProof);
        }
    }

    let fresh_nonce = mint_nonce(
        context.nonce_key,
        context.issuer,
        surface,
        context.now,
        bucket_seconds,
    );
    Ok(DpopCheckOutcome::Accepted {
        jkt: proof.jkt().clone(),
        fresh_nonce,
    })
}

/// Verifies an optional authorization-server DPoP proof, consumes its
/// single-use `(jkt, jti)` replay digest in `replay`, emits the corresponding
/// audit event on failure, and preserves the minted [`DpopNonce`] for both
/// accepted proofs and `use_dpop_nonce` retry challenges.
///
/// # Security invariant
///
/// Runs before code redemption or refresh-token rotation so a `use_dpop_nonce`
/// challenge never burns an authorization code or refresh token.
pub(crate) async fn verify_and_consume_as_proof(
    dpop_header: Option<&str>,
    expected_htm: DpopHttpMethod,
    htu_origin: &Issuer,
    endpoint: Endpoint,
    context: &DpopVerificationContext<'_>,
    replay: &dyn ReplayStore,
    audit: &mut AuditTrail,
) -> Result<AsDpopOutcome, Fault> {
    let Some(compact) = dpop_header else {
        return Ok(AsDpopOutcome::Absent);
    };
    match verify_and_consume_proof(
        compact,
        expected_htm,
        htu_origin,
        DpopEndpoint::AuthorizationServer { endpoint },
        context,
        replay,
        audit,
    )
    .await?
    {
        DpopCheckOutcome::Accepted { jkt, fresh_nonce } => {
            Ok(AsDpopOutcome::Accepted { jkt, fresh_nonce })
        }
        DpopCheckOutcome::UseDpopNonce(nonce) => Ok(AsDpopOutcome::UseDpopNonce(nonce)),
        DpopCheckOutcome::InvalidProof => Ok(AsDpopOutcome::InvalidProof),
    }
}

fn verify_dpop_proof_internal(
    compact: &str,
    expected_htm: DpopHttpMethod,
    expected_htu: &str,
    resource_binding: Option<(&str, &JwkThumbprint)>,
    surface: DpopNonceSurface,
    context: &DpopVerificationContext<'_>,
) -> Result<VerifiedDpopProof, DpopVerificationError> {
    // 1. Bounded 3-segment compact JWS framing with canonical base64url.
    let (header_b64, payload_b64, header_bytes, payload_bytes, signature) =
        split_and_decode_compact_jws(compact).map_err(|_| DpopVerificationError::Malformed)?;

    let header = parse_unique_json_object(&header_bytes).ok_or(DpopVerificationError::Malformed)?;

    // 4. Reject forbidden header parameters before trusting any field.
    for forbidden in FORBIDDEN_DPOP_HEADERS {
        if header.contains_key(forbidden) {
            return Err(DpopVerificationError::ForbiddenHeader);
        }
    }

    // 2. Enforce exact `typ == "dpop+jwt"`.
    match header.get("typ").and_then(Value::as_str) {
        Some(DPOP_PROOF_TYPE_HEADER) => {}
        _ => return Err(DpopVerificationError::WrongTokenType),
    }

    // 3. Enforce supported asymmetric algorithm (`ES256`, `Ed25519`, legacy
    // `EdDSA`, `ES384`, or `ML-DSA-{44,65,87}`).
    let alg_str = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(DpopVerificationError::UnsupportedAlgorithm)?;
    let algorithm =
        Algorithm::parse_jws_verify(alg_str).ok_or(DpopVerificationError::UnsupportedAlgorithm)?;

    // Reject wrong signature length before parsing the embedded JWK so
    // malformed proofs cannot trigger public-key decoding work.
    if signature.len() != algorithm.signature_length() {
        return Err(DpopVerificationError::Malformed);
    }

    // 5. Parse and cryptographically validate embedded public `jwk` object.
    let jwk_object = header
        .get("jwk")
        .and_then(Value::as_object)
        .ok_or(DpopVerificationError::InvalidPublicKey)?;
    let public_material = PublicKeyMaterial::from_jwk_object(jwk_object)
        .map_err(|_| DpopVerificationError::InvalidPublicKey)?;
    if public_material.algorithm() != algorithm {
        return Err(DpopVerificationError::InvalidPublicKey);
    }
    let jkt = JwkThumbprint::from_material(&public_material);

    // On resource-server requests, reject wrong-key proofs via cheap SHA-256
    // thumbprint comparison before running signature verification (and before
    // lazily expanding an ML-DSA NTT matrix).
    if let Some((_, expected_jkt)) = resource_binding
        && &jkt != expected_jkt
    {
        return Err(DpopVerificationError::ThumbprintMismatch);
    }

    // 6. Verify JWS signature over exact raw `<header_b64>.<payload_b64>` octets.
    let signing_input_len = header_b64.len() + 1 + payload_b64.len();
    let signing_input = &compact.as_bytes()[..signing_input_len];
    if !public_material.verify_jws_signature(signing_input, &signature) {
        return Err(DpopVerificationError::SignatureInvalid);
    }

    // Parse duplicate-key-free payload JSON object.
    let claims =
        parse_unique_json_object(&payload_bytes).ok_or(DpopVerificationError::MalformedClaims)?;

    // 7. Validate required printable ASCII `jti` (`1..=128` bytes).
    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .ok_or(DpopVerificationError::MalformedClaims)?;
    if !is_valid_dpop_jti(jti) {
        return Err(DpopVerificationError::MalformedClaims);
    }

    // 8. Validate required `htm` matching expected HTTP method.
    let htm = claims
        .get("htm")
        .and_then(Value::as_str)
        .ok_or(DpopVerificationError::MalformedClaims)?;
    if htm != expected_htm.as_str() {
        return Err(DpopVerificationError::MethodMismatch);
    }

    // 9. Validate required `htu` with RFC 3986 sections 6.2.2 and 6.2.3 normalization.
    let raw_htu = claims
        .get("htu")
        .and_then(Value::as_str)
        .ok_or(DpopVerificationError::MalformedClaims)?;
    let normalized_htu = normalize_htu(raw_htu).ok_or(DpopVerificationError::UriMismatch)?;
    let normalized_expected =
        normalize_htu(expected_htu).ok_or(DpopVerificationError::UriMismatch)?;
    if normalized_htu != normalized_expected {
        return Err(DpopVerificationError::UriMismatch);
    }

    // 10. Validate required integer `iat` within bounded freshness window.
    let iat_secs = claims
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or(DpopVerificationError::MalformedClaims)?;
    let iat = from_numeric_date(iat_secs).ok_or(DpopVerificationError::MalformedClaims)?;
    let max_age_ms = i64::try_from(
        context
            .nonce_lifetime
            .as_millis()
            .max(MIN_IAT_AGE_WINDOW_MS),
    )
    .unwrap_or(i64::MAX);
    if iat.as_millis() < context.now.as_millis().saturating_sub(max_age_ms)
        || iat.as_millis()
            > context
                .now
                .as_millis()
                .saturating_add(MAX_FUTURE_IAT_SKEW_MS)
    {
        return Err(DpopVerificationError::StaleOrFutureIat);
    }

    // 12. For resource server proofs, verify `jkt` binding and `ath` BEFORE
    // issuing a `use_dpop_nonce` retry challenge.
    let ath = match resource_binding {
        Some((access_token, expected_jkt)) => {
            if &jkt != expected_jkt {
                return Err(DpopVerificationError::ThumbprintMismatch);
            }
            let presented_ath = claims
                .get("ath")
                .and_then(Value::as_str)
                .ok_or(DpopVerificationError::AccessTokenHashMismatch)?;
            let expected_ath = compute_ath(access_token);
            if presented_ath.len() != expected_ath.len()
                || !bool::from(presented_ath.as_bytes().ct_eq(expected_ath.as_bytes()))
            {
                return Err(DpopVerificationError::AccessTokenHashMismatch);
            }
            Some(presented_ath.to_owned())
        }
        None => match claims.get("ath") {
            None => None,
            Some(Value::String(value)) => Some(value.clone()),
            Some(_) => return Err(DpopVerificationError::MalformedClaims),
        },
    };

    // 11. Validate server-issued `DPoP-Nonce` on the expected surface.
    let bucket_seconds = nonce_bucket_seconds(context.nonce_lifetime);
    let nonce = match claims.get("nonce") {
        None => {
            if context.require_nonce {
                return Err(DpopVerificationError::UseDpopNonce);
            }
            None
        }
        Some(Value::String(presented)) => {
            if !verify_nonce(
                presented,
                context.nonce_key,
                context.issuer,
                surface,
                context.now,
                bucket_seconds,
            ) {
                return Err(DpopVerificationError::UseDpopNonce);
            }
            Some(presented.clone())
        }
        Some(_) => return Err(DpopVerificationError::MalformedClaims),
    };

    Ok(VerifiedDpopProof {
        jkt,
        jti: jti.to_owned(),
        htm: expected_htm,
        htu: normalized_htu,
        iat,
        ath,
        nonce,
        algorithm,
    })
}

/// Validates a non-empty bounded printable ASCII `jti` with no whitespace or
/// control characters.
fn is_valid_dpop_jti(jti: &str) -> bool {
    !jti.is_empty()
        && jti.len() <= MAX_DPOP_JTI_BYTES
        && jti.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Normalizes an HTTP target URI (`htu`) according to RFC 9449 section 4.3
/// item 9 and RFC 3986 sections 6.2.2 and 6.2.3 using the shared URI scanner.
///
/// Rejects any query (`?`), fragment (`#`), userinfo (`@`), non-ASCII or
/// control byte, invalid bracketed IPv6 literal, invalid percent-encoding, or
/// dot path segment (`.` or `..`, including percent-encoded forms such as
/// `%2e`). Lowercases scheme and host, canonicalizes bracketed IPv6 literals,
/// strips default ports (`:443` for `https` and `:80` for `http`), decodes
/// percent-encoded RFC 3986 unreserved characters, uppercases remaining
/// percent-encoding hex digits, and normalizes an empty path to `/`.
#[must_use]
pub fn normalize_htu(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 2_048 || !raw.is_ascii() {
        return None;
    }
    let parsed = uri::parse(raw).ok()?;
    if parsed.query.is_some() || parsed.fragment.is_some() {
        return None;
    }
    let (scheme, default_port) = uri::canonical_http_scheme(parsed.scheme)?;

    let normalized_host = if let Some(address) = parsed.ipv6 {
        format!("[{address}]")
    } else {
        normalize_reg_name(parsed.host)?
    };
    let normalized_port = parsed.port.filter(|&port| port != default_port);
    let normalized_path = normalize_path(parsed.path)?;

    let mut out = String::with_capacity(raw.len() + 1);
    out.push_str(scheme);
    out.push_str("://");
    out.push_str(&normalized_host);
    if let Some(port) = normalized_port {
        let _ = write!(out, ":{port}");
    }
    out.push_str(&normalized_path);
    Some(out)
}

/// Normalizes a non-IPv6 RFC 3986 `reg-name` host by decoding percent-encoded
/// unreserved bytes, lowercasing ASCII letters, and uppercasing remaining hex
/// escapes.
fn normalize_reg_name(host: &str) -> Option<String> {
    let mut out = String::with_capacity(host.len());
    let bytes = host.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let decoded = decode_percent_triplet(bytes, i)?;
            if is_unreserved_byte(decoded) {
                out.push((decoded as char).to_ascii_lowercase());
            } else {
                push_upper_percent(&mut out, decoded);
            }
            i += 3;
        } else if is_reg_name_byte(b) {
            out.push((b as char).to_ascii_lowercase());
            i += 1;
        } else {
            return None;
        }
    }
    Some(out)
}

fn normalize_path(raw_path: &str) -> Option<String> {
    if raw_path.is_empty() {
        return Some(String::from("/"));
    }
    if !raw_path.starts_with('/') {
        return None;
    }
    let bytes = raw_path.as_bytes();
    let mut normalized = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let decoded = decode_percent_triplet(bytes, i)?;
            if is_unreserved_byte(decoded) {
                normalized.push(decoded as char);
            } else {
                push_upper_percent(&mut normalized, decoded);
            }
            i += 3;
        } else if is_pchar_or_slash(b) {
            normalized.push(b as char);
            i += 1;
        } else {
            return None;
        }
    }

    // Reject dot segments after unreserved percent-decoding so `%2e` and `%2e%2e`
    // cannot smuggle path traversal past equality checks.
    for segment in normalized.split('/') {
        if segment == "." || segment == ".." {
            return None;
        }
    }
    Some(normalized)
}

fn decode_percent_triplet(bytes: &[u8], index: usize) -> Option<u8> {
    if index + 2 >= bytes.len() {
        return None;
    }
    let hi = hex_nibble(bytes[index + 1])?;
    let lo = hex_nibble(bytes[index + 2])?;
    Some((hi << 4) | lo)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn push_upper_percent(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0x0f) as usize] as char);
}

const fn is_unreserved_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

const fn is_sub_delim(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

const fn is_reg_name_byte(byte: u8) -> bool {
    is_unreserved_byte(byte) || is_sub_delim(byte)
}

const fn is_pchar_or_slash(byte: u8) -> bool {
    is_unreserved_byte(byte) || is_sub_delim(byte) || matches!(byte, b':' | b'@' | b'/')
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn test_issuer() -> Issuer {
        Issuer::parse("https://issuer.example").expect("valid issuer")
    }

    fn test_nonce_key() -> DpopNonceKey {
        DpopNonceKey::from_bytes([0x42_u8; 32])
    }

    fn test_now() -> Timestamp {
        Timestamp::from_millis(1_760_000_000_000)
    }

    fn test_lifetime() -> Lifetime {
        Lifetime::from_millis(120_000)
    }

    fn es256_keypair() -> (carozo_crypto::Es256SigningKey, serde_json::Value) {
        let sk = carozo_crypto::Es256SigningKey::from_scalar([0x11_u8; 32]).expect("valid scalar");
        let pk = sk.public_key();
        let (x, y) = pk.coordinates();
        let jwk = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(x),
            "y": URL_SAFE_NO_PAD.encode(y),
        });
        (sk, jwk)
    }

    fn ed25519_keypair() -> (carozo_crypto::Ed25519SigningKey, serde_json::Value) {
        let sk = carozo_crypto::Ed25519SigningKey::from_seed([0x22_u8; 32]);
        let pk = sk.public_key();
        let jwk = serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(pk.as_bytes()),
        });
        (sk, jwk)
    }

    fn build_es256_proof(
        sk: &carozo_crypto::Es256SigningKey,
        header: &serde_json::Value,
        payload: &serde_json::Value,
    ) -> String {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header json"));
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("payload json"));
        let input = format!("{h}.{p}");
        let sig = sk.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    fn build_ed25519_proof(
        sk: &carozo_crypto::Ed25519SigningKey,
        header: &serde_json::Value,
        payload: &serde_json::Value,
    ) -> String {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header json"));
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("payload json"));
        let input = format!("{h}.{p}");
        let sig = sk.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    /// Verifies the normative RFC 9449 Figure 4 / Figure 9 P-256 JWK
    /// thumbprint test vector.
    #[test]
    fn rfc9449_figure_4_p256_thumbprint_vector_matches_exactly() {
        let jwk_val = serde_json::json!({
            "kty": "EC",
            "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
            "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
            "crv": "P-256"
        });
        let material = PublicKeyMaterial::from_jwk_object(jwk_val.as_object().expect("jwk object"))
            .expect("valid RFC 9449 P-256 key");
        let jkt = JwkThumbprint::from_material(&material);
        assert_eq!(jkt.as_str(), "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I");
    }

    #[test]
    fn nonce_key_redacts_debug_and_round_trips_canonical_base64url() {
        let key = test_nonce_key();
        assert_eq!(format!("{key:?}"), "DpopNonceKey(<redacted>)");
        let encoded = key.encode_base64url();
        assert_eq!(encoded.len(), DPOP_NONCE_KEY_ENCODED_LEN);
        let parsed = DpopNonceKey::parse_base64url(&encoded).expect("round-trip");
        assert_eq!(parsed.as_bytes(), key.as_bytes());
        assert_eq!(
            DpopNonceKey::parse_base64url("too-short"),
            Err(DpopNonceKeyError::Malformed)
        );
        // Non-canonical trailing bit flip (`'B'` = 0b000001 has a non-zero trailing bit) must be rejected.
        let mut tampered = encoded.as_bytes().to_vec();
        tampered[42] = b'B';
        let tampered_str = String::from_utf8(tampered).expect("ascii");
        assert_eq!(
            DpopNonceKey::parse_base64url(&tampered_str),
            Err(DpopNonceKeyError::Malformed)
        );
    }

    #[test]
    fn stateless_nonce_isolates_as_and_rs_surfaces_and_rotates_two_buckets() {
        let key = test_nonce_key();
        let issuer = test_issuer();
        let other_issuer = Issuer::parse("https://other.example").expect("other issuer");
        let bucket_secs = nonce_bucket_seconds(test_lifetime());
        assert_eq!(bucket_secs, 60);

        let t0 = Timestamp::from_millis(1_760_000_040_000); // bucket N
        let as_nonce = mint_nonce(
            &key,
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            t0,
            bucket_secs,
        );
        assert_eq!(as_nonce.as_str().len(), DPOP_NONCE_ENCODED_LEN);

        // Valid in same bucket on AS surface.
        assert!(verify_nonce(
            as_nonce.as_str(),
            &key,
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            t0,
            bucket_secs,
        ));
        // Rejected on RS surface (RFC 9449 section 9 separation).
        assert!(!verify_nonce(
            as_nonce.as_str(),
            &key,
            &issuer,
            DpopNonceSurface::ResourceServer,
            t0,
            bucket_secs,
        ));
        // Rejected for a different issuer or different key.
        assert!(!verify_nonce(
            as_nonce.as_str(),
            &key,
            &other_issuer,
            DpopNonceSurface::AuthorizationServer,
            t0,
            bucket_secs,
        ));
        assert!(!verify_nonce(
            as_nonce.as_str(),
            &DpopNonceKey::from_bytes([0x99_u8; 32]),
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            t0,
            bucket_secs,
        ));

        // Still valid in bucket N + 1.
        let t1 = Timestamp::from_millis(t0.as_millis() + 60_000);
        assert!(verify_nonce(
            as_nonce.as_str(),
            &key,
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            t1,
            bucket_secs,
        ));

        // Expired in bucket N + 2.
        let t2 = Timestamp::from_millis(t0.as_millis() + 120_000);
        assert!(!verify_nonce(
            as_nonce.as_str(),
            &key,
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            t2,
            bucket_secs,
        ));

        // Future bucket N - 1 relative to minted bucket N is rejected.
        let t_past = Timestamp::from_millis(t0.as_millis() - 60_000);
        assert!(!verify_nonce(
            as_nonce.as_str(),
            &key,
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            t_past,
            bucket_secs,
        ));
    }

    #[test]
    fn verify_for_as_accepts_es256_and_ed25519_and_enforces_all_rules() {
        let issuer = test_issuer();
        let key = test_nonce_key();
        let now = test_now();
        let lifetime = test_lifetime();
        let ctx_required = DpopVerificationContext {
            issuer: &issuer,
            nonce_key: &key,
            require_nonce: true,
            nonce_lifetime: lifetime,
            now,
        };
        let ctx_optional = DpopVerificationContext {
            require_nonce: false,
            ..ctx_required
        };
        let nonce = mint_nonce(
            &key,
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            now,
            nonce_bucket_seconds(lifetime),
        );
        let htu = "https://issuer.example/oauth2/token";

        // Valid ES256 proof with default port and mixed case host in htu.
        let (es_sk, es_jwk) = es256_keypair();
        let es_header = serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": es_jwk,
        });
        let es_payload = serde_json::json!({
            "jti": "proof-1",
            "htm": "POST",
            "htu": "HTTPS://ISSUER.EXAMPLE:443/oauth2/token",
            "iat": now.as_millis() / 1_000,
            "nonce": nonce.as_str(),
        });
        let proof = build_es256_proof(&es_sk, &es_header, &es_payload);
        let verified =
            VerifiedDpopProof::verify_for_as(&proof, DpopHttpMethod::Post, htu, &ctx_required)
                .expect("valid ES256 DPoP proof");
        assert_eq!(verified.algorithm(), Algorithm::Es256);
        assert_eq!(verified.htm(), DpopHttpMethod::Post);
        assert_eq!(verified.htu(), htu);
        assert_eq!(verified.jti(), "proof-1");
        assert_eq!(verified.nonce(), Some(nonce.as_str()));

        // Valid Ed25519 proof (and legacy EdDSA alg identifier).
        let (ed_sk, ed_jwk) = ed25519_keypair();
        for alg in ["Ed25519", "EdDSA"] {
            let header = serde_json::json!({
                "typ": "dpop+jwt",
                "alg": alg,
                "jwk": ed_jwk,
            });
            let payload = serde_json::json!({
                "jti": format!("ed-{alg}"),
                "htm": "POST",
                "htu": htu,
                "iat": now.as_millis() / 1_000,
                "nonce": nonce.as_str(),
            });
            let compact = build_ed25519_proof(&ed_sk, &header, &payload);
            let verified_ed = VerifiedDpopProof::verify_for_as(
                &compact,
                DpopHttpMethod::Post,
                htu,
                &ctx_required,
            )
            .expect("valid Ed25519 DPoP proof");
            assert_eq!(verified_ed.algorithm(), Algorithm::Ed25519);
        }

        // Missing nonce when require_nonce=true returns UseDpopNonce.
        let no_nonce_payload = serde_json::json!({
            "jti": "proof-no-nonce",
            "htm": "POST",
            "htu": htu,
            "iat": now.as_millis() / 1_000,
        });
        let no_nonce_proof = build_es256_proof(&es_sk, &es_header, &no_nonce_payload);
        assert_eq!(
            VerifiedDpopProof::verify_for_as(
                &no_nonce_proof,
                DpopHttpMethod::Post,
                htu,
                &ctx_required,
            ),
            Err(DpopVerificationError::UseDpopNonce)
        );
        // Same proof succeeds when require_nonce=false.
        assert!(
            VerifiedDpopProof::verify_for_as(
                &no_nonce_proof,
                DpopHttpMethod::Post,
                htu,
                &ctx_optional,
            )
            .is_ok()
        );
        // RS nonce presented to AS endpoint returns UseDpopNonce even when require_nonce=false.
        let rs_nonce = mint_nonce(
            &key,
            &issuer,
            DpopNonceSurface::ResourceServer,
            now,
            nonce_bucket_seconds(lifetime),
        );
        let cross_surface_payload = serde_json::json!({
            "jti": "proof-cross",
            "htm": "POST",
            "htu": htu,
            "iat": now.as_millis() / 1_000,
            "nonce": rs_nonce.as_str(),
        });
        let cross_proof = build_es256_proof(&es_sk, &es_header, &cross_surface_payload);
        assert_eq!(
            VerifiedDpopProof::verify_for_as(
                &cross_proof,
                DpopHttpMethod::Post,
                htu,
                &ctx_optional,
            ),
            Err(DpopVerificationError::UseDpopNonce)
        );
    }

    #[test]
    fn verify_rejects_negative_security_cases() {
        let issuer = test_issuer();
        let key = test_nonce_key();
        let now = test_now();
        let lifetime = test_lifetime();
        let ctx = DpopVerificationContext {
            issuer: &issuer,
            nonce_key: &key,
            require_nonce: true,
            nonce_lifetime: lifetime,
            now,
        };
        let (es_sk, es_jwk) = es256_keypair();
        let htu = "https://issuer.example/oauth2/token";
        let nonce = mint_nonce(
            &key,
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            now,
            nonce_bucket_seconds(lifetime),
        );
        let valid_payload = serde_json::json!({
            "jti": "neg-1",
            "htm": "POST",
            "htu": htu,
            "iat": now.as_millis() / 1_000,
            "nonce": nonce.as_str(),
        });

        // Wrong typ.
        let bad_typ = build_es256_proof(
            &es_sk,
            &serde_json::json!({"typ": "JWT", "alg": "ES256", "jwk": es_jwk}),
            &valid_payload,
        );
        assert_eq!(
            VerifiedDpopProof::verify_for_as(&bad_typ, DpopHttpMethod::Post, htu, &ctx),
            Err(DpopVerificationError::WrongTokenType)
        );

        // Forbidden header (jku).
        let forbidden = build_es256_proof(
            &es_sk,
            &serde_json::json!({
                "typ": "dpop+jwt",
                "alg": "ES256",
                "jku": "https://attacker.example/jwks",
                "jwk": es_jwk,
            }),
            &valid_payload,
        );
        assert_eq!(
            VerifiedDpopProof::verify_for_as(&forbidden, DpopHttpMethod::Post, htu, &ctx),
            Err(DpopVerificationError::ForbiddenHeader)
        );

        // Unsupported alg ("none" and "HS256").
        for alg in ["none", "HS256"] {
            let bad_alg = build_es256_proof(
                &es_sk,
                &serde_json::json!({"typ": "dpop+jwt", "alg": alg, "jwk": es_jwk}),
                &valid_payload,
            );
            assert_eq!(
                VerifiedDpopProof::verify_for_as(&bad_alg, DpopHttpMethod::Post, htu, &ctx),
                Err(DpopVerificationError::UnsupportedAlgorithm)
            );
        }

        // Embedded private member `d` inside `jwk`.
        let mut private_jwk = es_jwk.clone();
        private_jwk
            .as_object_mut()
            .expect("jwk object")
            .insert(String::from("d"), serde_json::json!("secret"));
        let priv_proof = build_es256_proof(
            &es_sk,
            &serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": private_jwk}),
            &valid_payload,
        );
        assert_eq!(
            VerifiedDpopProof::verify_for_as(&priv_proof, DpopHttpMethod::Post, htu, &ctx),
            Err(DpopVerificationError::InvalidPublicKey)
        );

        // Mismatched key type vs alg (Ed25519 JWK with ES256 alg).
        let (_, ed_jwk) = ed25519_keypair();
        let alg_mismatch = build_es256_proof(
            &es_sk,
            &serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": ed_jwk}),
            &valid_payload,
        );
        assert_eq!(
            VerifiedDpopProof::verify_for_as(&alg_mismatch, DpopHttpMethod::Post, htu, &ctx),
            Err(DpopVerificationError::InvalidPublicKey)
        );

        // Wrong method.
        let valid_header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": es_jwk});
        let wrong_htm = build_es256_proof(
            &es_sk,
            &valid_header,
            &serde_json::json!({
                "jti": "neg-htm",
                "htm": "GET",
                "htu": htu,
                "iat": now.as_millis() / 1_000,
                "nonce": nonce.as_str(),
            }),
        );
        assert_eq!(
            VerifiedDpopProof::verify_for_as(&wrong_htm, DpopHttpMethod::Post, htu, &ctx),
            Err(DpopVerificationError::MethodMismatch)
        );

        // Query string in htu rejected.
        let query_htu = build_es256_proof(
            &es_sk,
            &valid_header,
            &serde_json::json!({
                "jti": "neg-htu",
                "htm": "POST",
                "htu": "https://issuer.example/oauth2/token?foo=bar",
                "iat": now.as_millis() / 1_000,
                "nonce": nonce.as_str(),
            }),
        );
        assert_eq!(
            VerifiedDpopProof::verify_for_as(&query_htu, DpopHttpMethod::Post, htu, &ctx),
            Err(DpopVerificationError::UriMismatch)
        );

        // Stale iat rejected.
        let stale = build_es256_proof(
            &es_sk,
            &valid_header,
            &serde_json::json!({
                "jti": "neg-iat",
                "htm": "POST",
                "htu": htu,
                "iat": (now.as_millis() / 1_000) - 300,
                "nonce": nonce.as_str(),
            }),
        );
        assert_eq!(
            VerifiedDpopProof::verify_for_as(&stale, DpopHttpMethod::Post, htu, &ctx),
            Err(DpopVerificationError::StaleOrFutureIat)
        );
    }

    #[test]
    fn verify_for_resource_checks_ath_thumbprint_and_rs_nonce() {
        let issuer = test_issuer();
        let key = test_nonce_key();
        let now = test_now();
        let lifetime = test_lifetime();
        let ctx = DpopVerificationContext {
            issuer: &issuer,
            nonce_key: &key,
            require_nonce: true,
            nonce_lifetime: lifetime,
            now,
        };
        let (es_sk, es_jwk) = es256_keypair();
        let jkt = JwkThumbprint::parse(&es_sk.public_key().thumbprint()).expect("jkt");
        let htu = "https://issuer.example/oauth2/userinfo";
        let access_token = "eyJhbGciOiJFUzI1NiJ9.payload.sig";
        let ath = compute_ath(access_token);
        let rs_nonce = mint_nonce(
            &key,
            &issuer,
            DpopNonceSurface::ResourceServer,
            now,
            nonce_bucket_seconds(lifetime),
        );
        let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": es_jwk});
        let payload = serde_json::json!({
            "jti": "rs-1",
            "htm": "GET",
            "htu": htu,
            "iat": now.as_millis() / 1_000,
            "ath": ath,
            "nonce": rs_nonce.as_str(),
        });
        let proof = build_es256_proof(&es_sk, &header, &payload);

        let verified = VerifiedDpopProof::verify_for_resource(
            &proof,
            DpopHttpMethod::Get,
            htu,
            access_token,
            &jkt,
            &ctx,
        )
        .expect("valid resource proof");
        assert_eq!(verified.jkt(), &jkt);
        assert_eq!(verified.ath(), Some(ath.as_str()));

        // Wrong access token -> AccessTokenHashMismatch.
        assert_eq!(
            VerifiedDpopProof::verify_for_resource(
                &proof,
                DpopHttpMethod::Get,
                htu,
                "other-access-token",
                &jkt,
                &ctx,
            ),
            Err(DpopVerificationError::AccessTokenHashMismatch)
        );

        // Wrong bound thumbprint -> ThumbprintMismatch.
        let (ed_sk, _) = ed25519_keypair();
        let other_jkt = JwkThumbprint::parse(&ed_sk.public_key().thumbprint()).expect("other jkt");
        assert_eq!(
            VerifiedDpopProof::verify_for_resource(
                &proof,
                DpopHttpMethod::Get,
                htu,
                access_token,
                &other_jkt,
                &ctx,
            ),
            Err(DpopVerificationError::ThumbprintMismatch)
        );
    }

    #[test]
    fn htu_normalization_handles_rfc3986_rules_and_rejects_traversal() {
        assert_eq!(
            normalize_htu("HTTPS://Example.COM:443/oauth2/%74oken").as_deref(),
            Some("https://example.com/oauth2/token")
        );
        assert_eq!(
            normalize_htu("http://127.0.0.1:80").as_deref(),
            Some("http://127.0.0.1/")
        );
        assert_eq!(
            normalize_htu("https://issuer.example:8443/oauth2/token%2fextra").as_deref(),
            Some("https://issuer.example:8443/oauth2/token%2Fextra")
        );
        // Canonicalizes bracketed IPv6 literals and elides default ports.
        assert_eq!(
            normalize_htu("https://[::01]:443/oauth2/token"),
            normalize_htu("https://[::1]/oauth2/token")
        );
        assert_eq!(
            normalize_htu("https://[::01]:443/oauth2/token").as_deref(),
            Some("https://[::1]/oauth2/token")
        );
        assert_eq!(
            normalize_htu("http://[2001:0DB8::0001]:80/oauth2/token").as_deref(),
            Some("http://[2001:db8::1]/oauth2/token")
        );
        // Rejects malformed bracketed IPv6 literals and bracketed IPv4.
        assert_eq!(normalize_htu("https://[::::::]/oauth2/token"), None);
        assert_eq!(normalize_htu("https://[127.0.0.1]/oauth2/token"), None);
        assert_eq!(
            normalize_htu("https://issuer.example/oauth2/token?a=1"),
            None
        );
        assert_eq!(
            normalize_htu("https://issuer.example/oauth2/token#frag"),
            None
        );
        assert_eq!(
            normalize_htu("https://user@issuer.example/oauth2/token"),
            None
        );
        assert_eq!(
            normalize_htu("https://issuer.example/oauth2/../token"),
            None
        );
        assert_eq!(
            normalize_htu("https://issuer.example/oauth2/%2e%2e/token"),
            None
        );
        assert_eq!(normalize_htu("https://issuer.example/oauth2/./token"), None);
    }

    proptest! {
        #[test]
        fn normalize_htu_is_idempotent(
            scheme in prop_oneof![Just("http"), Just("https"), Just("HTTP"), Just("HTTPS")],
            host in "[a-zA-Z0-9-]{1,12}\\.[a-zA-Z]{2,6}",
            port in prop_oneof![Just(""), Just(":80"), Just(":443"), Just(":8443")],
            segment in "[a-zA-Z0-9_-]{1,12}",
        ) {
            let candidate = format!("{scheme}://{host}{port}/oauth2/{segment}");
            let once = normalize_htu(&candidate).expect("valid candidate URI");
            let twice = normalize_htu(&once).expect("normalized URI must re-normalize");
            prop_assert_eq!(once, twice);
        }

        #[test]
        fn stateless_nonce_verifies_for_minted_surface_and_rejects_cross_surface(
            key_bytes in prop::array::uniform32(any::<u8>()),
            ts_secs in 1_000_000_i64..2_000_000_000_i64,
            bucket_secs in 10_u64..1_800_u64,
            is_as in any::<bool>(),
        ) {
            let key = DpopNonceKey::from_bytes(key_bytes);
            let issuer = test_issuer();
            let now = Timestamp::from_millis(ts_secs * 1_000);
            let surface = if is_as {
                DpopNonceSurface::AuthorizationServer
            } else {
                DpopNonceSurface::ResourceServer
            };
            let other = if is_as {
                DpopNonceSurface::ResourceServer
            } else {
                DpopNonceSurface::AuthorizationServer
            };
            let minted = mint_nonce(&key, &issuer, surface, now, bucket_secs);
            prop_assert!(verify_nonce(minted.as_str(), &key, &issuer, surface, now, bucket_secs));
            prop_assert!(!verify_nonce(minted.as_str(), &key, &issuer, other, now, bucket_secs));
        }
    }

    #[test]
    fn mldsa87_dpop_proof_with_embedded_akp_jwk_verifies_within_bounds() {
        let issuer = test_issuer();
        let nonce_key = DpopNonceKey::from_bytes([0x99_u8; 32]);
        let now = Timestamp::from_millis(1_700_000_000_000);
        let nonce_lifetime = Lifetime::from_millis(60_000);
        let ctx = DpopVerificationContext {
            issuer: &issuer,
            now,
            nonce_key: &nonce_key,
            nonce_lifetime,
            require_nonce: false,
        };
        let sk = carozo_crypto::MlDsaSigningKey::from_seed(
            carozo_crypto::MlDsaVariant::MlDsa87,
            [0x77; 32],
        );
        let pub_b64 = URL_SAFE_NO_PAD.encode(sk.public_key().as_bytes());
        let expected_jkt = JwkThumbprint::parse(&sk.public_key().thumbprint()).unwrap();
        let header = format!(
            r#"{{"alg":"ML-DSA-87","typ":"dpop+jwt","jwk":{{"kty":"AKP","alg":"ML-DSA-87","pub":"{pub_b64}"}}}}"#
        );
        let payload = r#"{"jti":"mldsa87-dpop-1","htm":"POST","htu":"https://issuer.example/oauth2/token","iat":1700000000}"#;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(payload.as_bytes())
        );
        let sig = sk.sign(signing_input.as_bytes());
        let proof = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig));
        assert!(
            proof.len() > 8_192,
            "ML-DSA-87 DPoP proof exceeds old 8 KiB bound"
        );
        let verified = VerifiedDpopProof::verify_for_as(
            &proof,
            DpopHttpMethod::Post,
            "https://issuer.example/oauth2/token",
            &ctx,
        )
        .expect("ML-DSA-87 DPoP proof must verify");
        assert_eq!(verified.algorithm(), Algorithm::MlDsa87);
        assert_eq!(verified.jkt(), &expected_jkt);
    }

    #[test]
    fn future_skewed_dpop_proof_cannot_be_replayed_before_iat_window_expires() {
        use crate::test_support::{FixtureGrants, block_on, sign_es256_dpop_proof};

        let issuer = test_issuer();
        let nonce_key = DpopNonceKey::from_bytes([0x51; 32]);
        let t0 = Timestamp::from_millis(1_700_000_000_000);
        let nonce_lifetime = Lifetime::from_millis(60_000);
        let sk = carozo_crypto::Es256SigningKey::from_scalar([0x52; 32]).unwrap();
        // Proof carries `iat = t0 + 60s` (at the allowed future-skew boundary).
        let proof = sign_es256_dpop_proof(
            &sk,
            "POST",
            "https://issuer.example/oauth2/token",
            (t0.as_millis() / 1_000) + 60,
            "future-skew-jti",
            None,
            None,
        );
        let replay = FixtureGrants::new();

        // 1. Accepted at t0 when nonce enforcement is disabled.
        let ctx_t0 = DpopVerificationContext {
            issuer: &issuer,
            now: t0,
            nonce_key: &nonce_key,
            nonce_lifetime,
            require_nonce: false,
        };
        let mut audit = AuditTrail::empty();
        let first = block_on(verify_and_consume_as_proof(
            Some(&proof),
            DpopHttpMethod::Post,
            &issuer,
            Endpoint::Token,
            &ctx_t0,
            &replay,
            &mut audit,
        ))
        .unwrap();
        assert!(matches!(first, AsDpopOutcome::Accepted { .. }));

        // 2. Replaying at t0 + 61s and t0 + 120s must fail as replayed because
        //    the proof `iat` is still fresh relative to `t0 + 120s`.
        for offset_ms in [61_000_i64, 120_000_i64] {
            let ctx_later = DpopVerificationContext {
                issuer: &issuer,
                now: Timestamp::from_millis(t0.as_millis() + offset_ms),
                nonce_key: &nonce_key,
                nonce_lifetime,
                require_nonce: false,
            };
            let mut replay_audit = AuditTrail::empty();
            let second = block_on(verify_and_consume_as_proof(
                Some(&proof),
                DpopHttpMethod::Post,
                &issuer,
                Endpoint::Token,
                &ctx_later,
                &replay,
                &mut replay_audit,
            ))
            .unwrap();
            assert!(
                matches!(second, AsDpopOutcome::InvalidProof),
                "future-skewed DPoP proof must not be accepted at offset {offset_ms}ms"
            );
            assert!(
                replay_audit
                    .events()
                    .iter()
                    .any(|e| e.kind() == "dpop_proof_replayed"),
                "replay at offset {offset_ms}ms must emit dpop_proof_replayed"
            );
        }

        // 3. At t0 + 121s the proof `iat` is stale and fails verification before replay.
        let ctx_stale = DpopVerificationContext {
            issuer: &issuer,
            now: Timestamp::from_millis(t0.as_millis() + 121_000),
            nonce_key: &nonce_key,
            nonce_lifetime,
            require_nonce: false,
        };
        let mut stale_audit = AuditTrail::empty();
        let third = block_on(verify_and_consume_as_proof(
            Some(&proof),
            DpopHttpMethod::Post,
            &issuer,
            Endpoint::Token,
            &ctx_stale,
            &replay,
            &mut stale_audit,
        ))
        .unwrap();
        assert!(matches!(third, AsDpopOutcome::InvalidProof));
    }
}
