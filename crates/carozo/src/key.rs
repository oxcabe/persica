//! Key identifiers, algorithms, public keys, and the published key set.
//!
//! A key identifier names one key inside a key set. A public key carries no
//! private member, and the published key set serializes only the parameters
//! that a verifier needs.

use core::fmt;
use core::hash::{Hash, Hasher};
use core::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use thiserror::Error;

use crate::digest::decode_canonical_base64url;
use crate::time::{Lifetime, Timestamp, from_numeric_date, to_numeric_date};

/// The longest accepted key identifier, in bytes.
///
/// The limit bounds the work that a comparison performs and keeps the
/// identifier inside the size that a JSON Web Key Set entry carries without
/// truncation.
const KEY_ID_MAX_LENGTH: usize = 64;

/// The length of one coordinate of a P-256 public key, in bytes.
///
/// The fixed length is the security property: a coordinate of any other length
/// is unrepresentable, so an import cannot produce a key with a truncated or
/// padded coordinate.
const P256_COORDINATE_LENGTH: usize = 32;

/// The length of one coordinate of a P-384 public key, in bytes.
const P384_COORDINATE_LENGTH: usize = 48;

/// The length of an Ed25519 compressed public key, in bytes.
const ED25519_PUBLIC_KEY_LENGTH: usize = 32;

/// Exact character length of an RFC 7638 SHA-256 JWK thumbprint in unpadded
/// base64url.
pub const JWK_THUMBPRINT_LENGTH: usize = 43;

/// Maximum number of public keys permitted in one client JWK Set.
pub const MAX_CLIENT_JWKS_KEYS: usize = 8;

/// Maximum accepted byte length of one serialized client JWK Set JSON document.
///
/// Sized at 48 KiB so an 8-key client JWK Set of `ML-DSA-87` `AKP` entries
/// (~28.5 KiB compact plus optional formatting whitespace) parses cleanly while
/// bounding attacker-controlled memory.
pub const MAX_CLIENT_JWKS_BYTES: usize = 49_152;

/// Canonical unpadded base64url length of a 32-byte coordinate or key.
const ENCODED_KEY_BYTES_LENGTH: usize = 43;

/// Canonical unpadded base64url length of a 48-byte P-384 coordinate.
const ENCODED_P384_COORDINATE_LENGTH: usize = 64;

/// The identifier of one key in a key set.
///
/// The value is one to sixty-four bytes from the alphabet `A` to `Z`, `a` to
/// `z`, `0` to `9`, `.`, `_`, and `-`. That alphabet matches the RFC 7517 `kid`
/// value, which a client echoes when it selects a key.
///
/// # Security invariant
///
/// Construction accepts only the stated alphabet, by a linear byte scan, so an
/// identifier cannot carry a delimiter, a quote, a newline, or a byte that a
/// serializer would escape. The type therefore cannot inject a sibling member
/// into a key set entry or a log line.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyId(String);

impl KeyId {
    /// Parses a key identifier.
    ///
    /// # Security invariant
    ///
    /// The scan is linear in the input length and touches each byte once, so a
    /// hostile identifier cannot cause backtracking or a length-dependent
    /// slowdown. An empty value and a value longer than sixty-four bytes are
    /// refused, so every accepted identifier fits a key set entry.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyIdError`] when the value is empty, is longer than
    /// sixty-four bytes, or carries a byte outside the alphabet.
    ///
    /// ```
    /// # use carozo::KeyId;
    /// assert!(KeyId::parse("2026-11-signing_1").is_ok());
    /// assert!(KeyId::parse("key/1").is_err());
    /// ```
    pub fn parse(value: &str) -> Result<KeyId, KeyIdError> {
        let bytes = value.as_bytes();
        if bytes.is_empty() {
            return Err(KeyIdError::Empty);
        }
        if bytes.len() > KEY_ID_MAX_LENGTH {
            return Err(KeyIdError::TooLong);
        }
        for &byte in bytes {
            if !is_key_id_byte(byte) {
                return Err(KeyIdError::ForbiddenCharacter);
            }
        }
        Ok(KeyId(value.to_owned()))
    }

    /// Returns the identifier as a string slice.
    ///
    /// # Security invariant
    ///
    /// The slice is the accepted value, so a comparison against a received
    /// `kid` is the exact byte comparison that key selection requires.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    /// Writes the identifier exactly as it was accepted.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for KeyId {
    type Err = KeyIdError;

    /// Parses a key identifier, with the rules of [`KeyId::parse`].
    fn from_str(value: &str) -> Result<KeyId, KeyIdError> {
        KeyId::parse(value)
    }
}

/// The reason that a key identifier was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum KeyIdError {
    /// The value is empty.
    #[error("the key identifier is empty")]
    Empty,
    /// The value is longer than sixty-four bytes.
    #[error("the key identifier is longer than sixty-four bytes")]
    TooLong,
    /// The value carries a byte outside the accepted alphabet.
    #[error("the key identifier carries a character outside the accepted alphabet")]
    ForbiddenCharacter,
}

/// Reports whether a byte belongs to the key identifier alphabet.
const fn is_key_id_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'
    )
}

/// A signature algorithm that this server can sign with and verify.
///
/// The enum is closed over the algorithms that the server implements and it has
/// no unsigned variant. A new algorithm arrives as a new variant, which changes
/// the enum and never the interface around it.
///
/// # Security invariant
///
/// An unsigned token cannot be constructed, because no variant denotes the
/// `none` algorithm. A caller that selects an algorithm from received text must
/// map the text to a variant and reject the text when no variant matches, so
/// the received text never selects a verification path by itself.
///
/// ```compile_fail,E0599
/// # use carozo::Algorithm;
/// // The enum has no `None` variant, so the `none` algorithm cannot be named,
/// // and a token that carries it cannot select a verification path.
/// let unsigned = Algorithm::None;
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum Algorithm {
    /// ECDSA over the P-256 curve with SHA-256, which RFC 7518 registers as
    /// `ES256`.
    Es256,
    /// Ed25519 signatures, which RFC 9864 registers as `Ed25519`.
    Ed25519,
    /// ECDSA over the P-384 curve with SHA-384, which RFC 7518 registers as
    /// `ES384`.
    Es384,
    /// FIPS 204 ML-DSA-44 post-quantum signatures, which RFC 9964 registers as
    /// `ML-DSA-44`.
    MlDsa44,
    /// FIPS 204 ML-DSA-65 post-quantum signatures, which RFC 9964 registers as
    /// `ML-DSA-65`.
    MlDsa65,
    /// FIPS 204 ML-DSA-87 post-quantum signatures, which RFC 9964 registers as
    /// `ML-DSA-87`.
    MlDsa87,
}

impl Algorithm {
    /// Returns the registered JSON Web Signature algorithm identifier for
    /// issuance and discovery publication.
    ///
    /// # Security invariant
    ///
    /// Returns the fully specified RFC 7518, RFC 9864, or RFC 9964 identifier
    /// (never deprecated polymorphic `EdDSA`), so published discovery documents
    /// and key set entries cannot disagree with the active signing algorithm.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Algorithm::Es256 => "ES256",
            Algorithm::Ed25519 => "Ed25519",
            Algorithm::Es384 => "ES384",
            Algorithm::MlDsa44 => "ML-DSA-44",
            Algorithm::MlDsa65 => "ML-DSA-65",
            Algorithm::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Returns the registered JSON Web Key `crv` name for elliptic-curve and
    /// octet-key-pair algorithms, or `None` for RFC 9964 `AKP` algorithms.
    ///
    /// # Security invariant
    ///
    /// `AKP` keys carry no `crv` member under RFC 9964, so returning `None`
    /// prevents emitting or accepting invalid `crv` parameters on `ML-DSA`
    /// keys.
    #[must_use]
    pub const fn curve(self) -> Option<&'static str> {
        match self {
            Algorithm::Es256 => Some("P-256"),
            Algorithm::Ed25519 => Some("Ed25519"),
            Algorithm::Es384 => Some("P-384"),
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => None,
        }
    }

    /// Returns the registered JSON Web Key `kty` value for this algorithm.
    ///
    /// # Security invariant
    ///
    /// Matches RFC 7518 (`EC` for P-256 and P-384), RFC 8037 (`OKP` for
    /// Ed25519), and RFC 9964 (`AKP` for ML-DSA), ensuring JWK publication
    /// never emits a mismatched key type.
    #[must_use]
    pub const fn key_type(self) -> &'static str {
        match self {
            Algorithm::Es256 | Algorithm::Es384 => "EC",
            Algorithm::Ed25519 => "OKP",
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => "AKP",
        }
    }

    /// Returns the exact raw JWS signature length for this algorithm, in bytes.
    ///
    /// # Security invariant
    ///
    /// Every verifier checks received signature slices against this exact
    /// width before dispatching to `carozo-crypto`, rejecting truncated, padded,
    /// or cross-algorithm signatures early.
    #[must_use]
    pub const fn signature_length(self) -> usize {
        match self {
            Algorithm::Es256 | Algorithm::Ed25519 => 64,
            Algorithm::Es384 => carozo_crypto::ES384_SIGNATURE_LENGTH,
            Algorithm::MlDsa44 => carozo_crypto::ML_DSA_44_SIGNATURE_LENGTH,
            Algorithm::MlDsa65 => carozo_crypto::ML_DSA_65_SIGNATURE_LENGTH,
            Algorithm::MlDsa87 => carozo_crypto::ML_DSA_87_SIGNATURE_LENGTH,
        }
    }

    /// Parses a fully specified JWS algorithm identifier for issuance.
    ///
    /// # Security invariant
    ///
    /// Rejects `none`, symmetric algorithms, and deprecated polymorphic
    /// `EdDSA`, accepting only registered asymmetric algorithms this build
    /// issues.
    #[must_use]
    pub fn parse_jws(value: &str) -> Option<Algorithm> {
        match value {
            "ES256" => Some(Algorithm::Es256),
            "Ed25519" => Some(Algorithm::Ed25519),
            "ES384" => Some(Algorithm::Es384),
            "ML-DSA-44" => Some(Algorithm::MlDsa44),
            "ML-DSA-65" => Some(Algorithm::MlDsa65),
            "ML-DSA-87" => Some(Algorithm::MlDsa87),
            _ => None,
        }
    }

    /// Parses a JWS algorithm identifier accepted during signature verification.
    ///
    /// Per RFC 9864, accepts fully specified `Ed25519` as well as legacy
    /// `EdDSA` on verification while refusing `EdDSA` for new issuance.
    ///
    /// # Security invariant
    ///
    /// Rejects `none`, symmetric algorithms, and every unregistered value, so
    /// untrusted headers cannot select an unsupported verification path.
    #[must_use]
    pub fn parse_jws_verify(value: &str) -> Option<Algorithm> {
        match value {
            "ES256" => Some(Algorithm::Es256),
            "Ed25519" | "EdDSA" => Some(Algorithm::Ed25519),
            "ES384" => Some(Algorithm::Es384),
            "ML-DSA-44" => Some(Algorithm::MlDsa44),
            "ML-DSA-65" => Some(Algorithm::MlDsa65),
            "ML-DSA-87" => Some(Algorithm::MlDsa87),
            _ => None,
        }
    }
}

impl fmt::Display for Algorithm {
    /// Writes the registered JSON Web Signature algorithm identifier.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Internal validated public key representation sealed inside
/// [`PublicKeyMaterial`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum SealedPublicKeyMaterial {
    P256(carozo_crypto::Es256PublicKey),
    Ed25519(carozo_crypto::Ed25519PublicKey),
    P384(carozo_crypto::Es384PublicKey),
    MlDsa(carozo_crypto::MlDsaPublicKey),
}

impl Hash for SealedPublicKeyMaterial {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            SealedPublicKeyMaterial::P256(key) => {
                0_u8.hash(state);
                let (x, y) = key.coordinates();
                x.hash(state);
                y.hash(state);
            }
            SealedPublicKeyMaterial::Ed25519(key) => {
                1_u8.hash(state);
                key.as_bytes().hash(state);
            }
            SealedPublicKeyMaterial::P384(key) => {
                2_u8.hash(state);
                let (x, y) = key.coordinates();
                x.hash(state);
                y.hash(state);
            }
            SealedPublicKeyMaterial::MlDsa(key) => {
                3_u8.hash(state);
                key.variant().hash(state);
                key.as_bytes().hash(state);
            }
        }
    }
}

/// Validated public key material keyed to its exact signature algorithm.
///
/// # Security invariant
///
/// Every value passes cryptographic validation through `carozo-crypto` at
/// construction time, so off-curve P-256 or P-384 coordinates, the point at
/// infinity, non-canonical Ed25519 encodings, small-order Ed25519 points, and
/// wrong-length ML-DSA keys are unrepresentable. Holds public material only and
/// carries no private scalar or seed.
///
/// ```compile_fail,E0423
/// # use carozo::PublicKeyMaterial;
/// // Internal representation is sealed so unvalidated points cannot be constructed.
/// let _forged = PublicKeyMaterial::P256 { x: [1_u8; 32], y: [2_u8; 32] };
/// ```
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PublicKeyMaterial(SealedPublicKeyMaterial);

impl PublicKeyMaterial {
    /// Validates and constructs P-256 (`ES256`) public key material from affine
    /// 32-byte coordinates.
    ///
    /// # Security invariant
    ///
    /// Validates on-curve P-256 point membership through
    /// [`carozo_crypto::Es256PublicKey::from_sec1_uncompressed`] so off-curve
    /// coordinates and the point at infinity are rejected at construction.
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError::InvalidKeyMaterial`] when `(x, y)` is not a valid
    /// P-256 curve point.
    pub fn p256(
        x: [u8; P256_COORDINATE_LENGTH],
        y: [u8; P256_COORDINATE_LENGTH],
    ) -> Result<PublicKeyMaterial, JwkError> {
        let mut sec1 = [0_u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&x);
        sec1[33..65].copy_from_slice(&y);
        let key = carozo_crypto::Es256PublicKey::from_sec1_uncompressed(&sec1)
            .map_err(|_| JwkError::InvalidKeyMaterial)?;
        Ok(PublicKeyMaterial(SealedPublicKeyMaterial::P256(key)))
    }

    /// Validates and constructs P-384 (`ES384`) public key material from affine
    /// 48-byte coordinates.
    ///
    /// # Security invariant
    ///
    /// Validates on-curve P-384 point membership through
    /// [`carozo_crypto::Es384PublicKey::from_sec1_uncompressed`] so off-curve
    /// coordinates and the point at infinity are rejected at construction.
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError::InvalidKeyMaterial`] when `(x, y)` is not a valid
    /// P-384 curve point.
    pub fn p384(
        x: [u8; P384_COORDINATE_LENGTH],
        y: [u8; P384_COORDINATE_LENGTH],
    ) -> Result<PublicKeyMaterial, JwkError> {
        let mut sec1 = [0_u8; carozo_crypto::ES384_SEC1_UNCOMPRESSED_LENGTH];
        sec1[0] = 0x04;
        sec1[1..1 + P384_COORDINATE_LENGTH].copy_from_slice(&x);
        sec1[1 + P384_COORDINATE_LENGTH..].copy_from_slice(&y);
        let key = carozo_crypto::Es384PublicKey::from_sec1_uncompressed(&sec1)
            .map_err(|_| JwkError::InvalidKeyMaterial)?;
        Ok(PublicKeyMaterial(SealedPublicKeyMaterial::P384(key)))
    }

    /// Validates and constructs Ed25519 public key material from thirty-two
    /// compressed Edwards bytes.
    ///
    /// # Security invariant
    ///
    /// Rejects non-canonical encodings and small-order weak points through
    /// [`carozo_crypto::Ed25519PublicKey::from_bytes`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError::InvalidKeyMaterial`] when `bytes` does not encode a
    /// valid non-weak Ed25519 public key.
    pub fn ed25519(bytes: [u8; ED25519_PUBLIC_KEY_LENGTH]) -> Result<PublicKeyMaterial, JwkError> {
        let key = carozo_crypto::Ed25519PublicKey::from_bytes(&bytes)
            .map_err(|_| JwkError::InvalidKeyMaterial)?;
        Ok(PublicKeyMaterial(SealedPublicKeyMaterial::Ed25519(key)))
    }

    /// Validates and constructs FIPS 204 and RFC 9964 `ML-DSA` public key
    /// material for `algorithm` (`MlDsa44`, `MlDsa65`, or `MlDsa87`).
    ///
    /// # Security invariant
    ///
    /// Rejects non-ML-DSA algorithms and any raw byte slice whose length
    /// differs from the exact FIPS 204 public key width for `algorithm`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError::UnsupportedAlgorithm`] when `algorithm` is not an
    /// `ML-DSA` variant, and [`JwkError::InvalidKeyMaterial`] when `bytes` has
    /// the wrong length.
    pub fn ml_dsa(algorithm: Algorithm, bytes: &[u8]) -> Result<PublicKeyMaterial, JwkError> {
        let variant = match algorithm {
            Algorithm::MlDsa44 => carozo_crypto::MlDsaVariant::MlDsa44,
            Algorithm::MlDsa65 => carozo_crypto::MlDsaVariant::MlDsa65,
            Algorithm::MlDsa87 => carozo_crypto::MlDsaVariant::MlDsa87,
            _ => return Err(JwkError::UnsupportedAlgorithm),
        };
        let key = carozo_crypto::MlDsaPublicKey::from_bytes(variant, bytes)
            .map_err(|_| JwkError::InvalidKeyMaterial)?;
        Ok(PublicKeyMaterial(SealedPublicKeyMaterial::MlDsa(key)))
    }

    /// Returns the signature algorithm bound to this public key material.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        match &self.0 {
            SealedPublicKeyMaterial::P256(_) => Algorithm::Es256,
            SealedPublicKeyMaterial::Ed25519(_) => Algorithm::Ed25519,
            SealedPublicKeyMaterial::P384(_) => Algorithm::Es384,
            SealedPublicKeyMaterial::MlDsa(key) => match key.variant() {
                carozo_crypto::MlDsaVariant::MlDsa44 => Algorithm::MlDsa44,
                carozo_crypto::MlDsaVariant::MlDsa65 => Algorithm::MlDsa65,
                carozo_crypto::MlDsaVariant::MlDsa87 => Algorithm::MlDsa87,
            },
        }
    }

    /// Returns the 32-byte `x` member when this material is P-256 or Ed25519.
    #[must_use]
    pub fn x(&self) -> Option<[u8; 32]> {
        match &self.0 {
            SealedPublicKeyMaterial::P256(key) => Some(key.coordinates().0),
            SealedPublicKeyMaterial::Ed25519(key) => Some(key.as_bytes()),
            SealedPublicKeyMaterial::P384(_) | SealedPublicKeyMaterial::MlDsa(_) => None,
        }
    }

    /// Returns the 32-byte `y` coordinate when this material is P-256.
    #[must_use]
    pub fn y(&self) -> Option<[u8; P256_COORDINATE_LENGTH]> {
        match &self.0 {
            SealedPublicKeyMaterial::P256(key) => Some(key.coordinates().1),
            SealedPublicKeyMaterial::Ed25519(_)
            | SealedPublicKeyMaterial::P384(_)
            | SealedPublicKeyMaterial::MlDsa(_) => None,
        }
    }

    /// Returns the affine `(x, y)` coordinates when this material is P-256.
    #[must_use]
    pub fn p256_coordinates(
        &self,
    ) -> Option<([u8; P256_COORDINATE_LENGTH], [u8; P256_COORDINATE_LENGTH])> {
        match &self.0 {
            SealedPublicKeyMaterial::P256(key) => Some(key.coordinates()),
            SealedPublicKeyMaterial::Ed25519(_)
            | SealedPublicKeyMaterial::P384(_)
            | SealedPublicKeyMaterial::MlDsa(_) => None,
        }
    }

    /// Returns the affine 48-byte `(x, y)` coordinates when this material is
    /// P-384.
    #[must_use]
    pub fn p384_coordinates(
        &self,
    ) -> Option<([u8; P384_COORDINATE_LENGTH], [u8; P384_COORDINATE_LENGTH])> {
        match &self.0 {
            SealedPublicKeyMaterial::P384(key) => Some(key.coordinates()),
            SealedPublicKeyMaterial::P256(_)
            | SealedPublicKeyMaterial::Ed25519(_)
            | SealedPublicKeyMaterial::MlDsa(_) => None,
        }
    }

    /// Returns the 32-byte compressed Ed25519 public key when this material is
    /// Ed25519.
    #[must_use]
    pub fn as_bytes(&self) -> Option<[u8; ED25519_PUBLIC_KEY_LENGTH]> {
        match &self.0 {
            SealedPublicKeyMaterial::Ed25519(key) => Some(key.as_bytes()),
            SealedPublicKeyMaterial::P256(_)
            | SealedPublicKeyMaterial::P384(_)
            | SealedPublicKeyMaterial::MlDsa(_) => None,
        }
    }

    /// Returns the raw FIPS 204 public key bytes when this material is ML-DSA.
    #[must_use]
    pub fn ml_dsa_bytes(&self) -> Option<&[u8]> {
        match &self.0 {
            SealedPublicKeyMaterial::MlDsa(key) => Some(key.as_bytes()),
            SealedPublicKeyMaterial::P256(_)
            | SealedPublicKeyMaterial::Ed25519(_)
            | SealedPublicKeyMaterial::P384(_) => None,
        }
    }

    /// Parses and cryptographically validates one public JWK JSON object.
    ///
    /// # Security invariant
    ///
    /// Refuses any private or symmetric JWK member listed in
    /// [`PRIVATE_JWK_MEMBERS`] (including RFC 9964 `"priv"`), refuses
    /// unsupported key types, curves, uses, or algorithms, enforces canonical
    /// unpadded base64url encoding of key bytes, and validates P-256, P-384,
    /// Ed25519, and ML-DSA keys through `carozo-crypto`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError`] when the JWK carries a private member, names an
    /// unsupported type, curve, use, or algorithm, or holds invalid key
    /// material.
    pub fn from_jwk_object(
        object: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<PublicKeyMaterial, JwkError> {
        for forbidden in PRIVATE_JWK_MEMBERS {
            if object.contains_key(forbidden) {
                return Err(JwkError::PrivateMemberPresent);
            }
        }

        if let Some(use_value) = object.get("use")
            && use_value.as_str() != Some("sig")
        {
            return Err(JwkError::UnsupportedUse);
        }

        // RFC 7517 section 4.3 and RFC 9964 section 3: if `key_ops` is present
        // on a public signature-verification JWK, require a non-empty array of
        // unique strings permitting only `"verify"`.
        if let Some(key_ops) = object.get("key_ops") {
            let ops = key_ops.as_array().ok_or(JwkError::UnsupportedUse)?;
            if ops.is_empty() || ops.len() > 8 {
                return Err(JwkError::UnsupportedUse);
            }
            let mut saw_verify = false;
            for op in ops {
                match op.as_str() {
                    Some("verify") if !saw_verify => saw_verify = true,
                    _ => return Err(JwkError::UnsupportedUse),
                }
            }
            if !saw_verify {
                return Err(JwkError::UnsupportedUse);
            }
        }

        let kty = object
            .get("kty")
            .and_then(serde_json::Value::as_str)
            .ok_or(JwkError::UnsupportedKeyType)?;

        match kty {
            "EC" => {
                if object.contains_key("pub") {
                    return Err(JwkError::InvalidKeyMaterial);
                }
                let crv = object
                    .get("crv")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(JwkError::UnsupportedCurve)?;
                match crv {
                    "P-256" => {
                        if let Some(alg_value) = object.get("alg")
                            && alg_value.as_str() != Some("ES256")
                        {
                            return Err(JwkError::UnsupportedAlgorithm);
                        }
                        let x = decode_canonical_32(object.get("x"))?;
                        let y = decode_canonical_32(object.get("y"))?;
                        PublicKeyMaterial::p256(x, y)
                    }
                    "P-384" => {
                        if let Some(alg_value) = object.get("alg")
                            && alg_value.as_str() != Some("ES384")
                        {
                            return Err(JwkError::UnsupportedAlgorithm);
                        }
                        let x = decode_canonical_48(object.get("x"))?;
                        let y = decode_canonical_48(object.get("y"))?;
                        PublicKeyMaterial::p384(x, y)
                    }
                    _ => Err(JwkError::UnsupportedCurve),
                }
            }
            "OKP" => {
                let crv = object
                    .get("crv")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(JwkError::UnsupportedCurve)?;
                if crv != "Ed25519" {
                    return Err(JwkError::UnsupportedCurve);
                }
                if object.contains_key("y") || object.contains_key("pub") {
                    return Err(JwkError::InvalidKeyMaterial);
                }
                if let Some(alg_value) = object.get("alg") {
                    match alg_value.as_str() {
                        Some("Ed25519" | "EdDSA") => {}
                        _ => return Err(JwkError::UnsupportedAlgorithm),
                    }
                }
                let x = decode_canonical_32(object.get("x"))?;
                PublicKeyMaterial::ed25519(x)
            }
            "AKP" => {
                if object.contains_key("crv")
                    || object.contains_key("x")
                    || object.contains_key("y")
                {
                    return Err(JwkError::InvalidKeyMaterial);
                }
                let alg_str = object
                    .get("alg")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(JwkError::UnsupportedAlgorithm)?;
                let (algorithm, expected_pub_len) = match alg_str {
                    "ML-DSA-44" => (
                        Algorithm::MlDsa44,
                        carozo_crypto::ML_DSA_44_PUBLIC_KEY_LENGTH,
                    ),
                    "ML-DSA-65" => (
                        Algorithm::MlDsa65,
                        carozo_crypto::ML_DSA_65_PUBLIC_KEY_LENGTH,
                    ),
                    "ML-DSA-87" => (
                        Algorithm::MlDsa87,
                        carozo_crypto::ML_DSA_87_PUBLIC_KEY_LENGTH,
                    ),
                    _ => return Err(JwkError::UnsupportedAlgorithm),
                };
                let pub_str = object
                    .get("pub")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(JwkError::InvalidKeyMaterial)?;
                let pub_bytes = decode_canonical_base64url_exact(pub_str, expected_pub_len)?;
                PublicKeyMaterial::ml_dsa(algorithm, &pub_bytes)
            }
            _ => Err(JwkError::UnsupportedKeyType),
        }
    }

    /// Verifies a raw JWS signature over `signing_input` using this validated
    /// public key material.
    ///
    /// # Security invariant
    ///
    /// Enforces exact algorithm-specific signature byte width before calling
    /// `carozo-crypto` and returns `false` on any length or verification failure.
    #[must_use]
    pub fn verify_jws_signature(&self, signing_input: &[u8], signature: &[u8]) -> bool {
        match &self.0 {
            SealedPublicKeyMaterial::P256(key) => {
                let Ok(sig): Result<[u8; 64], _> = signature.try_into() else {
                    return false;
                };
                key.verify(signing_input, &sig)
            }
            SealedPublicKeyMaterial::Ed25519(key) => {
                let Ok(sig): Result<[u8; 64], _> = signature.try_into() else {
                    return false;
                };
                key.verify(signing_input, &sig)
            }
            SealedPublicKeyMaterial::P384(key) => {
                let Ok(sig): Result<[u8; carozo_crypto::ES384_SIGNATURE_LENGTH], _> =
                    signature.try_into()
                else {
                    return false;
                };
                key.verify(signing_input, &sig)
            }
            SealedPublicKeyMaterial::MlDsa(key) => key.verify(signing_input, signature),
        }
    }
}

/// Decodes one required canonical unpadded base64url 32-byte JWK member.
fn decode_canonical_32(value: Option<&serde_json::Value>) -> Result<[u8; 32], JwkError> {
    let encoded = value
        .and_then(serde_json::Value::as_str)
        .ok_or(JwkError::InvalidKeyMaterial)?;
    decode_canonical_base64url::<32, ENCODED_KEY_BYTES_LENGTH>(encoded)
        .ok_or(JwkError::InvalidKeyMaterial)
}

/// Decodes one required canonical unpadded base64url 48-byte P-384 coordinate.
fn decode_canonical_48(value: Option<&serde_json::Value>) -> Result<[u8; 48], JwkError> {
    let encoded = value
        .and_then(serde_json::Value::as_str)
        .ok_or(JwkError::InvalidKeyMaterial)?;
    decode_canonical_base64url::<48, ENCODED_P384_COORDINATE_LENGTH>(encoded)
        .ok_or(JwkError::InvalidKeyMaterial)
}

/// Decodes a canonical unpadded base64url byte string of exact decoded length
/// `expected_len`, rejecting wrong-length inputs in O(1) before allocation.
fn decode_canonical_base64url_exact(
    encoded: &str,
    expected_len: usize,
) -> Result<Vec<u8>, JwkError> {
    let expected_encoded_len = (expected_len / 3) * 4
        + match expected_len % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        };
    if encoded.len() != expected_encoded_len {
        return Err(JwkError::InvalidKeyMaterial);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| JwkError::InvalidKeyMaterial)?;
    if decoded.len() != expected_len || URL_SAFE_NO_PAD.encode(&decoded) != encoded {
        return Err(JwkError::InvalidKeyMaterial);
    }
    Ok(decoded)
}

/// An RFC 7638 SHA-256 JWK thumbprint encoded as canonical 43-character
/// unpadded base64url.
///
/// # Security invariant
///
/// Construction validates the exact 43-character canonical encoding of a
/// 32-byte SHA-256 digest, so truncated, padded, or non-canonical thumbprints
/// are unrepresentable. Derived thumbprints validate curve membership before
/// hashing required canonical JWK members.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct JwkThumbprint(String);

impl JwkThumbprint {
    /// Parses a canonical 43-character unpadded base64url SHA-256 JWK
    /// thumbprint.
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkThumbprintError::Malformed`] when the string is not a
    /// canonical 43-character unpadded base64url encoding of 32 bytes.
    pub fn parse(value: &str) -> Result<JwkThumbprint, JwkThumbprintError> {
        decode_canonical_base64url::<32, JWK_THUMBPRINT_LENGTH>(value)
            .ok_or(JwkThumbprintError::Malformed)?;
        Ok(JwkThumbprint(value.to_owned()))
    }

    /// Computes the canonical RFC 7638 or RFC 9964 SHA-256 thumbprint for `key`.
    ///
    /// # Security invariant
    ///
    /// Delegates canonical member hashing to `carozo-crypto` over the
    /// already-validated public key material (`ES256`, `Ed25519`, `ES384`, or
    /// `ML-DSA`).
    #[must_use]
    pub fn from_public_key(key: &PublicKey) -> JwkThumbprint {
        JwkThumbprint::from_material(key.material())
    }

    /// Computes the canonical RFC 7638 SHA-256 thumbprint for `material`.
    ///
    /// # Security invariant
    ///
    /// Because [`PublicKeyMaterial`] validates curve membership at
    /// construction, thumbprint derivation is infallible.
    #[must_use]
    pub fn from_material(material: &PublicKeyMaterial) -> JwkThumbprint {
        let thumbprint = match &material.0 {
            SealedPublicKeyMaterial::P256(key) => key.thumbprint(),
            SealedPublicKeyMaterial::Ed25519(key) => key.thumbprint(),
            SealedPublicKeyMaterial::P384(key) => key.thumbprint(),
            SealedPublicKeyMaterial::MlDsa(key) => key.thumbprint(),
        };
        JwkThumbprint(thumbprint)
    }

    /// Returns the canonical 43-character thumbprint string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for JwkThumbprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for JwkThumbprint {
    type Err = JwkThumbprintError;

    fn from_str(value: &str) -> Result<JwkThumbprint, JwkThumbprintError> {
        JwkThumbprint::parse(value)
    }
}

/// The reason a JWK thumbprint string was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum JwkThumbprintError {
    /// The string is not a canonical 43-character unpadded base64url digest.
    #[error("the JWK thumbprint is not a canonical 43-character base64url digest")]
    Malformed,
}

/// The reason an untrusted public JWK or client JWK Set was refused.
///
/// # Security invariant
///
/// Every variant is a closed unit enum carrying zero input bytes, so parsing
/// errors never echo key material or attacker-supplied text.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum JwkError {
    /// The JSON document is oversized, malformed, carries duplicate keys, or
    /// does not match the `{"keys":[...]}` structure.
    #[error("the JWK or JWK Set JSON document is malformed")]
    Malformed,
    /// A JWK contains a forbidden private or symmetric member.
    #[error("the JWK contains a forbidden private or symmetric key member")]
    PrivateMemberPresent,
    /// The JWK `kty` is missing or unsupported.
    #[error("the JWK key type is unsupported")]
    UnsupportedKeyType,
    /// The JWK `crv` is missing or unsupported.
    #[error("the JWK curve is unsupported")]
    UnsupportedCurve,
    /// The optional JWK `alg` disagrees with the key type or is unsupported.
    #[error("the JWK algorithm is unsupported or mismatches the key type")]
    UnsupportedAlgorithm,
    /// The optional JWK `use` is not `"sig"`.
    #[error("the JWK use parameter must be sig")]
    UnsupportedUse,
    /// The required JWK `kid` is missing or invalid.
    #[error("the JWK key identifier is missing or invalid")]
    InvalidKeyId,
    /// The JWK coordinates are malformed, off-curve, non-canonical, or weak.
    #[error("the JWK public key material is invalid")]
    InvalidKeyMaterial,
    /// The client JWK Set holds zero keys.
    #[error("the client JWK Set must contain at least one key")]
    EmptyKeySet,
    /// The client JWK Set exceeds [`MAX_CLIENT_JWKS_KEYS`].
    #[error("the client JWK Set exceeds the maximum of eight keys")]
    TooManyKeys,
    /// Two entries in the client JWK Set share one `kid`.
    #[error("the client JWK Set contains duplicate key identifiers")]
    DuplicateKeyId,
    /// A JWK validity window (`nbf` or `exp`) is malformed or inverted
    /// (`nbf >= exp`).
    #[error("the JWK validity window is malformed or inverted")]
    InvalidValidityWindow,
}

/// Alias for one public verification key registered in a [`ClientPublicKeySet`].
pub type ClientPublicKey = PublicKey;

/// A public verification key.
///
/// The value carries the key identifier, algorithm-typed public material, and
/// optional half-open validity bounds (`valid_from` / `valid_until`). It
/// carries no private member.
///
/// # Security invariant
///
/// The type holds public material only, so a public key can be published,
/// logged, and copied without exposing a signing capability. The algorithm is
/// derived directly from [`PublicKeyMaterial`], so the algorithm and key bytes
/// can never disagree. When both validity bounds are present, `valid_from <
/// valid_until` holds by construction.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PublicKey {
    key_id: KeyId,
    material: PublicKeyMaterial,
    valid_from: Option<Timestamp>,
    valid_until: Option<Timestamp>,
}

impl PublicKey {
    /// Creates a validated ES256 (P-256) public key from its identifier and
    /// affine coordinates.
    ///
    /// # Security invariant
    ///
    /// Validates on-curve P-256 membership through [`PublicKeyMaterial::p256`],
    /// making off-curve points and mismatched algorithms unrepresentable.
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError::InvalidKeyMaterial`] when `(x, y)` is not a valid
    /// P-256 curve point.
    pub fn es256(
        key_id: KeyId,
        x: [u8; P256_COORDINATE_LENGTH],
        y: [u8; P256_COORDINATE_LENGTH],
    ) -> Result<PublicKey, JwkError> {
        let material = PublicKeyMaterial::p256(x, y)?;
        Ok(PublicKey::from_material(key_id, material))
    }

    /// Creates a validated ES384 (P-384) public key from its identifier and
    /// 48-byte affine coordinates.
    ///
    /// # Security invariant
    ///
    /// Validates on-curve P-384 membership through [`PublicKeyMaterial::p384`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError::InvalidKeyMaterial`] when `(x, y)` is not a valid
    /// P-384 curve point.
    pub fn es384(
        key_id: KeyId,
        x: [u8; P384_COORDINATE_LENGTH],
        y: [u8; P384_COORDINATE_LENGTH],
    ) -> Result<PublicKey, JwkError> {
        let material = PublicKeyMaterial::p384(x, y)?;
        Ok(PublicKey::from_material(key_id, material))
    }

    /// Creates a validated Ed25519 public key from its identifier and 32-byte
    /// compressed encoding.
    ///
    /// # Security invariant
    ///
    /// Validates canonical non-weak Ed25519 point encoding through
    /// [`PublicKeyMaterial::ed25519`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError::InvalidKeyMaterial`] when `x` does not encode a
    /// valid non-weak Ed25519 public key.
    pub fn ed25519(
        key_id: KeyId,
        x: [u8; ED25519_PUBLIC_KEY_LENGTH],
    ) -> Result<PublicKey, JwkError> {
        let material = PublicKeyMaterial::ed25519(x)?;
        Ok(PublicKey::from_material(key_id, material))
    }

    /// Creates a validated RFC 9964 `ML-DSA` public key from its identifier,
    /// parameter set `algorithm`, and raw FIPS 204 public key bytes.
    ///
    /// # Security invariant
    ///
    /// Validates that `algorithm` is `MlDsa44`, `MlDsa65`, or `MlDsa87` and
    /// that `bytes` has exact FIPS 204 length.
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError::UnsupportedAlgorithm`] or
    /// [`JwkError::InvalidKeyMaterial`] on mismatch.
    pub fn ml_dsa(
        key_id: KeyId,
        algorithm: Algorithm,
        bytes: &[u8],
    ) -> Result<PublicKey, JwkError> {
        let material = PublicKeyMaterial::ml_dsa(algorithm, bytes)?;
        Ok(PublicKey::from_material(key_id, material))
    }

    /// Pairs a key identifier with already-validated [`PublicKeyMaterial`].
    ///
    /// # Security invariant
    ///
    /// Because [`PublicKeyMaterial`] enforces elliptic-curve validity at
    /// construction, pairing it with a [`KeyId`] is infallible.
    #[must_use]
    pub const fn from_material(key_id: KeyId, material: PublicKeyMaterial) -> PublicKey {
        PublicKey {
            key_id,
            material,
            valid_from: None,
            valid_until: None,
        }
    }

    /// Attaches optional half-open validity bounds (`[valid_from, valid_until)`)
    /// corresponding to JWK `nbf` and `exp` members.
    ///
    /// # Security invariant
    ///
    /// Rejects zero-length or inverted windows (`valid_from >= valid_until`).
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError::InvalidValidityWindow`] when `valid_from >=
    /// valid_until`.
    pub fn with_validity(
        mut self,
        valid_from: Option<Timestamp>,
        valid_until: Option<Timestamp>,
    ) -> Result<PublicKey, JwkError> {
        if let (Some(nbf), Some(exp)) = (valid_from, valid_until)
            && nbf.as_millis() >= exp.as_millis()
        {
            return Err(JwkError::InvalidValidityWindow);
        }
        self.valid_from = valid_from;
        self.valid_until = valid_until;
        Ok(self)
    }

    /// Returns the optional not-before validity instant (`nbf`).
    #[must_use]
    pub const fn valid_from(&self) -> Option<Timestamp> {
        self.valid_from
    }

    /// Returns the optional expiry validity instant (`exp`).
    #[must_use]
    pub const fn valid_until(&self) -> Option<Timestamp> {
        self.valid_until
    }

    /// Reports whether this key is within its configured validity window at
    /// `now` (`[valid_from, valid_until)`).
    ///
    /// # Security invariant
    ///
    /// Evaluates against caller-supplied `now` with zero ambient clock reads.
    #[must_use]
    pub const fn is_valid_at(&self, now: Timestamp) -> bool {
        let after_start = match self.valid_from {
            Some(nbf) => now.as_millis() >= nbf.as_millis(),
            None => true,
        };
        let before_end = match self.valid_until {
            Some(exp) => now.as_millis() < exp.as_millis(),
            None => true,
        };
        after_start && before_end
    }

    /// Returns the key identifier.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// Returns the algorithm that this key signs with.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.material.algorithm()
    }

    /// Returns the algorithm-typed public material.
    #[must_use]
    pub const fn material(&self) -> &PublicKeyMaterial {
        &self.material
    }

    /// Returns the affine `(x, y)` coordinates when this key is P-256.
    #[must_use]
    pub fn p256_coordinates(
        &self,
    ) -> Option<([u8; P256_COORDINATE_LENGTH], [u8; P256_COORDINATE_LENGTH])> {
        self.material.p256_coordinates()
    }

    /// Returns the affine 48-byte `(x, y)` coordinates when this key is P-384.
    #[must_use]
    pub fn p384_coordinates(
        &self,
    ) -> Option<([u8; P384_COORDINATE_LENGTH], [u8; P384_COORDINATE_LENGTH])> {
        self.material.p384_coordinates()
    }

    /// Returns the compressed 32-byte public key when this key is Ed25519.
    #[must_use]
    pub fn ed25519_bytes(&self) -> Option<[u8; ED25519_PUBLIC_KEY_LENGTH]> {
        self.material.as_bytes()
    }

    /// Returns the raw FIPS 204 public key bytes when this key is ML-DSA.
    #[must_use]
    pub fn ml_dsa_bytes(&self) -> Option<&[u8]> {
        self.material.ml_dsa_bytes()
    }

    /// Parses and cryptographically validates one public JWK object requiring
    /// a valid `kid` member.
    ///
    /// # Security invariant
    ///
    /// Enforces every check of [`PublicKeyMaterial::from_jwk_object`] and
    /// requires a valid [`KeyId`] in `kid`, refusing private members,
    /// unsupported algorithms, and invalid curve points.
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError`] when `kid` is absent or invalid or when the public
    /// key material fails validation.
    pub fn from_jwk_object(
        object: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<PublicKey, JwkError> {
        let material = PublicKeyMaterial::from_jwk_object(object)?;
        let kid_str = object
            .get("kid")
            .and_then(serde_json::Value::as_str)
            .ok_or(JwkError::InvalidKeyId)?;
        let key_id = KeyId::parse(kid_str).map_err(|_| JwkError::InvalidKeyId)?;
        let valid_from = parse_optional_jwk_timestamp(object, "nbf")?;
        let valid_until = parse_optional_jwk_timestamp(object, "exp")?;
        PublicKey::from_material(key_id, material).with_validity(valid_from, valid_until)
    }

    /// Verifies a raw JWS signature over `signing_input` using this public key.
    #[must_use]
    pub fn verify_jws_signature(&self, signing_input: &[u8], signature: &[u8]) -> bool {
        self.material.verify_jws_signature(signing_input, signature)
    }
}

/// Identifies the active signing key and its algorithm for token issuance.
///
/// # Security invariant
///
/// Pairs `key_id` and `algorithm` in one value so JWT header `alg` and `kid`
/// fields always match the key selected by the adapter.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct ActiveSigningKey {
    key_id: KeyId,
    algorithm: Algorithm,
}

impl ActiveSigningKey {
    /// Creates an active signing key reference from its identifier and
    /// algorithm.
    #[must_use]
    pub const fn new(key_id: KeyId, algorithm: Algorithm) -> ActiveSigningKey {
        ActiveSigningKey { key_id, algorithm }
    }

    /// Returns the active key identifier.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// Returns the active signing algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

/// Lifecycle state of one signing key in a [`KeyRing`].
///
/// # Security invariant
///
/// Captures the exact timestamps that govern publication and monotonic
/// retirement so a key cannot be retired before its longest issued token
/// lifetime has elapsed.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum KeyStatus {
    /// Pre-published in JWKS before becoming the active signing key.
    Staged,
    /// Currently used to sign new tokens for its algorithm.
    Active {
        /// The instant at which the key became active.
        activated_at: Timestamp,
    },
    /// No longer signs new tokens, but remains published in JWKS until
    /// `retire_at` so previously issued tokens still verify.
    VerifyOnly {
        /// The instant at which the key stopped signing new tokens.
        deactivated_at: Timestamp,
        /// The earliest instant at which the key may be retired from JWKS.
        retire_at: Timestamp,
    },
    /// Retired from JWKS after its retention window elapsed.
    Retired {
        /// The instant at which the key was retired.
        retired_at: Timestamp,
    },
}

/// One key entry tracked by a [`KeyRing`].
///
/// # Security invariant
///
/// Holds public key material and lifecycle timestamps only, never private
/// key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    key: PublicKey,
    created_at: Timestamp,
    status: KeyStatus,
}

impl KeyEntry {
    /// Creates a key entry from its public key, creation instant, and status.
    #[must_use]
    pub const fn new(key: PublicKey, created_at: Timestamp, status: KeyStatus) -> KeyEntry {
        KeyEntry {
            key,
            created_at,
            status,
        }
    }

    /// Returns the public key.
    #[must_use]
    pub const fn key(&self) -> &PublicKey {
        &self.key
    }

    /// Returns the key identifier.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        self.key.key_id()
    }

    /// Returns the key algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }

    /// Returns the creation instant of the key.
    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Returns the current lifecycle status.
    #[must_use]
    pub const fn status(&self) -> KeyStatus {
        self.status
    }

    /// Reports whether this key belongs in the published JWKS.
    #[must_use]
    pub const fn is_published(&self) -> bool {
        !matches!(self.status, KeyStatus::Retired { .. })
    }
}

/// Pure domain state machine enforcing the four signing-key lifecycle
/// invariants.
///
/// # Security invariant
///
/// 1. At most one key is [`KeyStatus::Active`] per [`Algorithm`], and promoting
///    a key demotes the previous active key of the same algorithm atomically.
/// 2. [`KeyRing::published_key_set`] publishes every non-retired key (`Active`,
///    `Staged`, and `VerifyOnly`).
/// 3. [`KeyRing::retire`] refuses to retire an active key or any `VerifyOnly`
///    key before `retire_at` elapses.
/// 4. `retire_at` is derived deterministically as `deactivated_at +
///    max_token_lifetime`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRing {
    entries: Vec<KeyEntry>,
}

impl KeyRing {
    /// Constructs a validated key ring from initial entries.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyRingError`] when the set is empty, contains duplicate key
    /// identifiers, contains more than one active key for the same algorithm,
    /// or contains no active key at all.
    pub fn new(entries: Vec<KeyEntry>) -> Result<KeyRing, KeyRingError> {
        if entries.is_empty() {
            return Err(KeyRingError::Empty);
        }
        let mut has_active = false;
        for (index, entry) in entries.iter().enumerate() {
            if entries[..index]
                .iter()
                .any(|earlier| earlier.key_id() == entry.key_id())
            {
                return Err(KeyRingError::DuplicateKeyId);
            }
            if matches!(entry.status, KeyStatus::Active { .. }) {
                has_active = true;
                if entries[..index].iter().any(|earlier| {
                    earlier.algorithm() == entry.algorithm()
                        && matches!(earlier.status, KeyStatus::Active { .. })
                }) {
                    return Err(KeyRingError::MultipleActiveKeys);
                }
            }
        }
        if !has_active {
            return Err(KeyRingError::NoActiveKey);
        }
        Ok(KeyRing { entries })
    }

    /// Pre-publishes a new key in [`KeyStatus::Staged`] so clients can cache it
    /// from JWKS before signing switches over.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyRingError::DuplicateKeyId`] when `key.key_id()` already
    /// exists in the ring.
    pub fn stage(&mut self, key: PublicKey, now: Timestamp) -> Result<(), KeyRingError> {
        if self
            .entries
            .iter()
            .any(|existing| existing.key_id() == key.key_id())
        {
            return Err(KeyRingError::DuplicateKeyId);
        }
        self.entries.push(KeyEntry {
            key,
            created_at: now,
            status: KeyStatus::Staged,
        });
        Ok(())
    }

    /// Promotes `kid` to [`KeyStatus::Active`] for its algorithm, moving any
    /// previous active key of the same algorithm to [`KeyStatus::VerifyOnly`]
    /// with `retire_at = now + max_token_lifetime`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyRingError::UnknownKey`] when `kid` is absent,
    /// [`KeyRingError::KeyAlreadyRetired`] when `kid` is already retired, or
    /// [`KeyRingError::LifetimeOverflow`] when `now + max_token_lifetime`
    /// overflows [`Timestamp`].
    pub fn promote(
        &mut self,
        kid: &KeyId,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<(), KeyRingError> {
        let target_index = self
            .entries
            .iter()
            .position(|entry| entry.key_id() == kid)
            .ok_or(KeyRingError::UnknownKey)?;
        if matches!(self.entries[target_index].status, KeyStatus::Retired { .. }) {
            return Err(KeyRingError::KeyAlreadyRetired);
        }
        if matches!(self.entries[target_index].status, KeyStatus::Active { .. }) {
            return Ok(());
        }
        let target_alg = self.entries[target_index].algorithm();
        let retire_at = now
            .checked_add(max_token_lifetime)
            .ok_or(KeyRingError::LifetimeOverflow)?;

        for (idx, entry) in self.entries.iter_mut().enumerate() {
            if idx != target_index
                && entry.algorithm() == target_alg
                && matches!(entry.status, KeyStatus::Active { .. })
            {
                entry.status = KeyStatus::VerifyOnly {
                    deactivated_at: now,
                    retire_at,
                };
            }
        }
        self.entries[target_index].status = KeyStatus::Active { activated_at: now };
        Ok(())
    }

    /// Transitions an active key to [`KeyStatus::VerifyOnly`] with
    /// `retire_at = now + max_token_lifetime`.
    ///
    /// Used during cross-algorithm rotation when the deployment switches active
    /// signing to a key of another [`Algorithm`] and moves the previous active
    /// key into its retention window.
    ///
    /// # Security invariant
    ///
    /// Refuses to deactivate the sole [`KeyStatus::Active`] key in the ring so
    /// the ring always holds at least one active signing key. Callers must
    /// promote a replacement key before deactivating the previous active key.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyRingError::UnknownKey`] when `kid` is absent,
    /// [`KeyRingError::NoActiveKey`] when `kid` is the sole active key in the
    /// ring, [`KeyRingError::KeyAlreadyRetired`] when `kid` is already
    /// retired, or [`KeyRingError::LifetimeOverflow`] when
    /// `now + max_token_lifetime` overflows [`Timestamp`].
    pub fn deactivate(
        &mut self,
        kid: &KeyId,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<(), KeyRingError> {
        let target_index = self
            .entries
            .iter()
            .position(|entry| entry.key_id() == kid)
            .ok_or(KeyRingError::UnknownKey)?;
        match self.entries[target_index].status {
            KeyStatus::Active { .. } => {
                let has_other_active = self.entries.iter().enumerate().any(|(idx, entry)| {
                    idx != target_index && matches!(entry.status, KeyStatus::Active { .. })
                });
                if !has_other_active {
                    return Err(KeyRingError::NoActiveKey);
                }
                let retire_at = now
                    .checked_add(max_token_lifetime)
                    .ok_or(KeyRingError::LifetimeOverflow)?;
                self.entries[target_index].status = KeyStatus::VerifyOnly {
                    deactivated_at: now,
                    retire_at,
                };
                Ok(())
            }
            KeyStatus::Staged | KeyStatus::VerifyOnly { .. } => Ok(()),
            KeyStatus::Retired { .. } => Err(KeyRingError::KeyAlreadyRetired),
        }
    }

    /// Retires `kid` from JWKS publication once its retention window elapses.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyRingError::UnknownKey`] when `kid` is absent,
    /// [`KeyRingError::CannotRetireActive`] when `kid` is active, or
    /// [`KeyRingError::RetentionNotElapsed`] when `kid` is `VerifyOnly` and
    /// `now < retire_at`.
    pub fn retire(&mut self, kid: &KeyId, now: Timestamp) -> Result<(), KeyRingError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.key_id() == kid)
            .ok_or(KeyRingError::UnknownKey)?;
        match entry.status {
            KeyStatus::Active { .. } => Err(KeyRingError::CannotRetireActive),
            KeyStatus::VerifyOnly { retire_at, .. } if now < retire_at => {
                Err(KeyRingError::RetentionNotElapsed { retire_at })
            }
            KeyStatus::Staged | KeyStatus::VerifyOnly { .. } => {
                entry.status = KeyStatus::Retired { retired_at: now };
                Ok(())
            }
            KeyStatus::Retired { .. } => Ok(()),
        }
    }

    /// Returns the active key entry for `algorithm`, when one exists.
    #[must_use]
    pub fn active_key(&self, algorithm: Algorithm) -> Option<&KeyEntry> {
        self.entries.iter().find(|entry| {
            entry.algorithm() == algorithm && matches!(entry.status, KeyStatus::Active { .. })
        })
    }

    /// Returns all tracked key entries in ring order.
    #[must_use]
    pub fn entries(&self) -> &[KeyEntry] {
        &self.entries
    }

    /// Builds the published [`PublicKeySet`] containing every unretired key.
    ///
    /// # Security invariant
    ///
    /// [`KeyRing`] maintains unique key identifiers and at least one
    /// [`KeyStatus::Active`] key across every transition, so the published key
    /// set is guaranteed non-empty and duplicate-free.
    #[must_use]
    pub fn published_key_set(&self) -> PublicKeySet {
        let published: Vec<PublicKey> = self
            .entries
            .iter()
            .filter(|entry| entry.is_published())
            .map(|entry| entry.key.clone())
            .collect();
        PublicKeySet::new(published)
            .expect("KeyRing maintains unique key identifiers and at least one active key")
    }
}

/// The reason a [`KeyRing`] construction or lifecycle transition was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum KeyRingError {
    /// The ring holds no keys.
    #[error("the key ring holds no keys")]
    Empty,
    /// Two entries share the same key identifier.
    #[error("the key ring holds two keys with the same identifier")]
    DuplicateKeyId,
    /// More than one active key exists for the same algorithm.
    #[error("the key ring holds more than one active key for one algorithm")]
    MultipleActiveKeys,
    /// No active signing key exists in the ring.
    #[error("the key ring holds no active signing key")]
    NoActiveKey,
    /// The named key identifier does not exist in the ring.
    #[error("the named key identifier does not exist in the key ring")]
    UnknownKey,
    /// A retired key cannot be reactivated.
    #[error("a retired key cannot be promoted back to active")]
    KeyAlreadyRetired,
    /// An active key cannot be retired before a replacement is promoted.
    #[error("an active signing key cannot be retired before another key is promoted")]
    CannotRetireActive,
    /// The key's longest issued token lifetime has not yet elapsed.
    #[error("the key cannot be retired before its retention deadline elapses")]
    RetentionNotElapsed {
        /// Earliest instant at which retirement is permitted.
        retire_at: Timestamp,
    },
    /// Adding the retention window to the current timestamp overflowed.
    #[error("computing the key retirement instant overflowed")]
    LifetimeOverflow,
}

/// The verification keys that this deployment publishes, in order.
///
/// # Security invariant
///
/// The set holds at least one key, and it holds at most one key per identifier.
/// An empty set would make every issued token unverifiable, and a duplicate
/// identifier would let a verifier pick a key that the server did not intend.
/// Both states are refused at construction, so neither can reach a published
/// document.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PublicKeySet(Vec<PublicKey>);

impl PublicKeySet {
    /// Creates a published key set, preserving the order of the keys.
    ///
    /// # Security invariant
    ///
    /// An empty set and a set with a duplicate identifier are refused, because
    /// a published set that no client can use, or one that names two keys
    /// identically, is a verification failure that must surface at startup
    /// rather than at the first token check.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeySetError::Empty`] when the slice holds no key, and
    /// [`KeySetError::DuplicateKeyId`] when two keys share an identifier.
    pub fn new(keys: Vec<PublicKey>) -> Result<PublicKeySet, KeySetError> {
        if keys.is_empty() {
            return Err(KeySetError::Empty);
        }
        for (index, key) in keys.iter().enumerate() {
            if keys[..index]
                .iter()
                .any(|earlier| earlier.key_id == key.key_id)
            {
                return Err(KeySetError::DuplicateKeyId);
            }
        }
        Ok(PublicKeySet(keys))
    }

    /// Creates a set that holds one key.
    ///
    /// # Security invariant
    ///
    /// A one-element set is non-empty, and an identifier cannot repeat inside
    /// it, so the two states that [`PublicKeySet::new`] refuses are
    /// unrepresentable here and the constructor has no error path. A caller
    /// that holds one key therefore has no refused-construction branch to
    /// handle, and a test that needs one published key cannot fail for an
    /// unrelated reason.
    #[must_use]
    pub fn single(key: PublicKey) -> PublicKeySet {
        PublicKeySet(vec![key])
    }

    /// Returns the keys in publication order.
    ///
    /// # Security invariant
    ///
    /// The slice holds public material only, so a caller can verify with it and
    /// can publish it without exposing a signing capability.
    #[must_use]
    pub fn keys(&self) -> &[PublicKey] {
        &self.0
    }

    /// Renders the set as a JSON Web Key Set, which RFC 7517 section 5
    /// defines.
    ///
    /// Each entry carries only its algorithm-specific public members (`kty`,
    /// `crv`, `x`, `y` for `EC`; `kty`, `crv`, `x` for `OKP`; `kty`, `pub` for
    /// `AKP`) alongside `use`, `alg`, and `kid`, with unpadded base64url
    /// encoding and no private members.
    ///
    /// # Security invariant
    ///
    /// The rendered document names public material only, so publishing it
    /// cannot disclose a private exponent, a prime factor, a Chinese remainder
    /// parameter, a symmetric key, or an `AKP` private seed. The entry type
    /// names none of [`PRIVATE_JWK_MEMBERS`], so a private member cannot be
    /// added by accident. Serialization of a fixed structure of strings cannot
    /// fail, so the method has no error path.
    ///
    /// ```
    /// # use carozo::{KeyId, PublicKey, PublicKeySet};
    /// const P256_GX: [u8; 32] = [
    ///     0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
    ///     0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    ///     0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0,
    ///     0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    /// ];
    /// const P256_GY: [u8; 32] = [
    ///     0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b,
    ///     0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    ///     0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce,
    ///     0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
    /// ];
    /// let key = PublicKey::es256(
    ///     KeyId::parse("2026-11-signing").unwrap(),
    ///     P256_GX,
    ///     P256_GY,
    /// )
    /// .unwrap();
    /// let set = PublicKeySet::single(key);
    /// let json: serde_json::Value = serde_json::from_str(&set.to_jwks_json()).unwrap();
    /// assert_eq!(json["keys"][0]["kty"], "EC");
    /// assert_eq!(json["keys"][0]["alg"], "ES256");
    /// assert_eq!(json["keys"][0]["kid"], "2026-11-signing");
    /// ```
    #[must_use]
    pub fn to_jwks_json(&self) -> String {
        let keys: Vec<Jwk<'_>> = self.0.iter().map(Jwk::from).collect();
        let set = JwkSet { keys };
        serde_json::to_string(&set).expect("a JSON Web Key Set of strings serializes")
    }
}

/// The reason that a key set was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum KeySetError {
    /// The set holds no key.
    #[error("the key set holds no key")]
    Empty,
    /// Two keys share an identifier.
    #[error("the key set holds two keys with the same identifier")]
    DuplicateKeyId,
}

/// Bounded set of validated public verification keys registered for one
/// `private_key_jwt` confidential client.
///
/// # Security invariant
///
/// Holds between one and [`MAX_CLIENT_JWKS_KEYS`] (8) cryptographically
/// validated `ES256`, `Ed25519`, `ES384`, or `ML-DSA` public keys with unique
/// [`KeyId`] values and zero private members. Key selection without a `kid`
/// succeeds only when exactly one key in the set matches the requested
/// [`Algorithm`], preventing ambiguous key fallback.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct ClientPublicKeySet(Vec<PublicKey>);

impl ClientPublicKeySet {
    /// Builds a validated client public key set from `keys`.
    ///
    /// # Security invariant
    ///
    /// Rejects empty sets, sets larger than [`MAX_CLIENT_JWKS_KEYS`], duplicate
    /// `kid` values, and any key whose curve point fails cryptographic
    /// validation.
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError`] when size, uniqueness, or curve-point invariants
    /// fail.
    pub fn new(keys: Vec<PublicKey>) -> Result<ClientPublicKeySet, JwkError> {
        if keys.is_empty() {
            return Err(JwkError::EmptyKeySet);
        }
        if keys.len() > MAX_CLIENT_JWKS_KEYS {
            return Err(JwkError::TooManyKeys);
        }
        for (index, key) in keys.iter().enumerate() {
            if keys[..index]
                .iter()
                .any(|earlier| earlier.key_id() == key.key_id())
            {
                return Err(JwkError::DuplicateKeyId);
            }
        }
        Ok(ClientPublicKeySet(keys))
    }

    /// Parses a client JWK Set JSON document (`{"keys":[...]}`) up to
    /// [`MAX_CLIENT_JWKS_BYTES`].
    ///
    /// # Security invariant
    ///
    /// Enforces the 48 KiB size ceiling ([`MAX_CLIENT_JWKS_BYTES`]), rejects
    /// duplicate JSON object keys at every nesting depth, requires the
    /// top-level object to carry only `keys`, refuses any private or symmetric
    /// JWK member (including `"priv"`), validates every key, and enforces
    /// unique `kid` values across 1 to 8 keys.
    ///
    /// # Error Conditions
    ///
    /// Returns [`JwkError`] on any JSON, size, key-member, curve, or
    /// uniqueness violation.
    pub fn parse_jwks_json(json: &str) -> Result<ClientPublicKeySet, JwkError> {
        if json.is_empty() || json.len() > MAX_CLIENT_JWKS_BYTES {
            return Err(JwkError::Malformed);
        }
        let root = crate::json_strict::parse_unique_json_object(json.as_bytes())
            .ok_or(JwkError::Malformed)?;
        if root.len() != 1 {
            return Err(JwkError::Malformed);
        }
        let entries = root
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .ok_or(JwkError::Malformed)?;
        if entries.is_empty() {
            return Err(JwkError::EmptyKeySet);
        }
        if entries.len() > MAX_CLIENT_JWKS_KEYS {
            return Err(JwkError::TooManyKeys);
        }
        let mut keys = Vec::with_capacity(entries.len());
        for entry in entries {
            let obj = entry.as_object().ok_or(JwkError::Malformed)?;
            let parsed = PublicKey::from_jwk_object(obj)?;
            if keys
                .iter()
                .any(|earlier: &PublicKey| earlier.key_id() == parsed.key_id())
            {
                return Err(JwkError::DuplicateKeyId);
            }
            keys.push(parsed);
        }
        Ok(ClientPublicKeySet(keys))
    }

    /// Returns the registered public keys in order.
    #[must_use]
    pub fn keys(&self) -> &[PublicKey] {
        &self.0
    }

    /// Selects a verification key matching optional `key_id` and `algorithm`.
    ///
    /// When `key_id` is `Some`, returns the exact matching entry only when its
    /// algorithm matches `algorithm`. When `key_id` is `None`, succeeds only
    /// when exactly one key in the set matches `algorithm`.
    #[must_use]
    pub fn select(&self, key_id: Option<&KeyId>, algorithm: Algorithm) -> Option<&PublicKey> {
        match key_id {
            Some(kid) => self
                .0
                .iter()
                .find(|entry| entry.key_id() == kid && entry.algorithm() == algorithm),
            None => self.sole_for_algorithm(algorithm),
        }
    }

    /// Selects a verification key matching optional `key_id` and `algorithm`
    /// whose configured validity window includes `now`.
    ///
    /// # Security invariant
    ///
    /// Enforces `[valid_from, valid_until)` per key at caller-supplied `now`.
    /// When `key_id` is `None`, succeeds only when exactly one key valid at
    /// `now` matches `algorithm`.
    #[must_use]
    pub fn select_at(
        &self,
        key_id: Option<&KeyId>,
        algorithm: Algorithm,
        now: Timestamp,
    ) -> Option<&PublicKey> {
        match key_id {
            Some(kid) => self.0.iter().find(|entry| {
                entry.key_id() == kid && entry.algorithm() == algorithm && entry.is_valid_at(now)
            }),
            None => self.sole_for_algorithm_at(algorithm, now),
        }
    }

    /// Finds a key by exact [`KeyId`] whose validity window includes `now`.
    #[must_use]
    pub fn find_by_kid_at(&self, key_id: &KeyId, now: Timestamp) -> Option<&PublicKey> {
        self.0
            .iter()
            .find(|entry| entry.key_id() == key_id && entry.is_valid_at(now))
    }

    /// Returns the unique key valid at `now` matching `algorithm`, or `None`
    /// when zero or multiple valid keys share that algorithm.
    #[must_use]
    pub fn sole_for_algorithm_at(
        &self,
        algorithm: Algorithm,
        now: Timestamp,
    ) -> Option<&PublicKey> {
        let mut iter = self
            .0
            .iter()
            .filter(|entry| entry.algorithm() == algorithm && entry.is_valid_at(now));
        let first = iter.next()?;
        if iter.next().is_some() {
            return None;
        }
        Some(first)
    }

    /// Finds a key by exact [`KeyId`] regardless of algorithm.
    #[must_use]
    pub fn find_by_kid(&self, key_id: &KeyId) -> Option<&PublicKey> {
        self.0.iter().find(|entry| entry.key_id() == key_id)
    }

    /// Returns the unique key matching `algorithm`, or `None` when zero or
    /// multiple keys share that algorithm.
    #[must_use]
    pub fn sole_for_algorithm(&self, algorithm: Algorithm) -> Option<&PublicKey> {
        let mut iter = self.0.iter().filter(|entry| entry.algorithm() == algorithm);
        let first = iter.next()?;
        if iter.next().is_some() {
            return None;
        }
        Some(first)
    }

    /// Serializes this key set to canonical public-only RFC 7517 JWKS JSON.
    ///
    /// # Security invariant
    ///
    /// Uses the same public-only `Jwk` projection as [`PublicKeySet`], so no
    /// private member from `PRIVATE_JWK_MEMBERS` can ever appear in output.
    #[must_use]
    pub fn to_jwks_json(&self) -> String {
        let keys: Vec<Jwk<'_>> = self.0.iter().map(Jwk::from).collect();
        let set = JwkSet { keys };
        serde_json::to_string(&set).expect("a client JSON Web Key Set serializes")
    }
}

/// The JSON Web Key members that carry private key material.
///
/// RFC 7518 section 6 defines eight private or symmetric members (`d`, `p`,
/// `q`, `dp`, `dq`, `qi`, `oth`, and `k`), and RFC 9964 section 3 adds `priv`
/// for `AKP` private seeds. The key set entry emits none of them, and parsers
/// reject all nine.
pub const PRIVATE_JWK_MEMBERS: [&str; 9] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

/// One key set entry, which is the published projection of a public key.
///
/// The struct lists every public member that the document carries, so the
/// serializer cannot emit any member in [`PRIVATE_JWK_MEMBERS`].
#[derive(Serialize)]
struct Jwk<'a> {
    /// The key type (`EC` for P-256 and P-384, `OKP` for Ed25519, `AKP` for
    /// ML-DSA).
    kty: &'static str,
    /// The curve name (`P-256`, `P-384`, or `Ed25519`), omitted for `AKP`.
    #[serde(skip_serializing_if = "Option::is_none")]
    crv: Option<&'static str>,
    /// The `x` coordinate or compressed `OKP` key bytes, omitted for `AKP`.
    #[serde(skip_serializing_if = "Option::is_none")]
    x: Option<String>,
    /// The `y` coordinate for `EC` keys, omitted for `OKP` and `AKP` keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    y: Option<String>,
    /// The raw public key bytes for RFC 9964 `AKP` keys, omitted for `EC` and
    /// `OKP`.
    #[serde(rename = "pub", skip_serializing_if = "Option::is_none")]
    pub_: Option<String>,
    /// The public key use, which is `sig` for a signing key.
    #[serde(rename = "use")]
    use_: &'static str,
    /// The algorithm identifier.
    alg: &'static str,
    /// The key identifier.
    kid: &'a str,
    /// Optional not-before validity instant (`nbf`), omitted when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    nbf: Option<i64>,
    /// Optional expiry validity instant (`exp`), omitted when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    exp: Option<i64>,
}

/// Parses an optional JWK numeric-date member (`nbf` or `exp`).
fn parse_optional_jwk_timestamp(
    object: &serde_json::Map<String, serde_json::Value>,
    member: &str,
) -> Result<Option<Timestamp>, JwkError> {
    let Some(value) = object.get(member) else {
        return Ok(None);
    };
    let secs = value.as_i64().ok_or(JwkError::InvalidValidityWindow)?;
    let instant = from_numeric_date(secs).ok_or(JwkError::InvalidValidityWindow)?;
    Ok(Some(instant))
}

impl<'a> From<&'a PublicKey> for Jwk<'a> {
    fn from(key: &'a PublicKey) -> Jwk<'a> {
        let alg = key.algorithm();
        let (x, y, pub_) = match &key.material.0 {
            SealedPublicKeyMaterial::P256(k) => {
                let (xb, yb) = k.coordinates();
                (
                    Some(URL_SAFE_NO_PAD.encode(xb)),
                    Some(URL_SAFE_NO_PAD.encode(yb)),
                    None,
                )
            }
            SealedPublicKeyMaterial::P384(k) => {
                let (xb, yb) = k.coordinates();
                (
                    Some(URL_SAFE_NO_PAD.encode(xb)),
                    Some(URL_SAFE_NO_PAD.encode(yb)),
                    None,
                )
            }
            SealedPublicKeyMaterial::Ed25519(k) => {
                (Some(URL_SAFE_NO_PAD.encode(k.as_bytes())), None, None)
            }
            SealedPublicKeyMaterial::MlDsa(k) => {
                (None, None, Some(URL_SAFE_NO_PAD.encode(k.as_bytes())))
            }
        };
        Jwk {
            kty: alg.key_type(),
            crv: alg.curve(),
            x,
            y,
            pub_,
            use_: "sig",
            alg: alg.name(),
            kid: key.key_id.as_str(),
            nbf: key.valid_from.map(to_numeric_date),
            exp: key.valid_until.map(to_numeric_date),
        }
    }
}

/// The published document, which holds one array member named `keys`.
#[derive(Serialize)]
struct JwkSet<'a> {
    /// The published entries, in publication order.
    keys: Vec<Jwk<'a>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The alphabet that a key identifier can use, as a test oracle.
    const KEY_ID_ALPHABET: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";

    fn key_id_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            proptest::sample::select(KEY_ID_ALPHABET.to_vec()),
            1..=KEY_ID_MAX_LENGTH,
        )
        .prop_map(|bytes| String::from_utf8(bytes).expect("the alphabet is ASCII"))
    }

    fn test_es256_key(kid: &str, seed_byte: u8) -> PublicKey {
        let scalar = [seed_byte.max(1); 32];
        let (x, y) = carozo_crypto::Es256SigningKey::from_scalar(scalar)
            .expect("valid P-256 scalar")
            .public_key()
            .coordinates();
        PublicKey::es256(KeyId::parse(kid).expect("a valid identifier"), x, y)
            .expect("valid P-256 public key")
    }

    fn test_ed25519_key(kid: &str, seed_byte: u8) -> PublicKey {
        let bytes = carozo_crypto::Ed25519SigningKey::from_seed([seed_byte; 32])
            .public_key()
            .as_bytes();
        PublicKey::ed25519(KeyId::parse(kid).expect("a valid identifier"), bytes)
            .expect("valid Ed25519 public key")
    }

    prop_compose! {
        fn public_key_strategy()(
            key_id in key_id_strategy(),
            is_ed25519 in any::<bool>(),
            seed in 1_u8..=250_u8,
        ) -> PublicKey {
            let key_id = KeyId::parse(&key_id).expect("the generator emits a valid identifier");
            if is_ed25519 {
                let bytes = carozo_crypto::Ed25519SigningKey::from_seed([seed; 32])
                    .public_key()
                    .as_bytes();
                PublicKey::ed25519(key_id, bytes).expect("derived Ed25519 key is valid")
            } else {
                let (x, y) = carozo_crypto::Es256SigningKey::from_scalar([seed; 32])
                    .expect("non-zero scalar is valid")
                    .public_key()
                    .coordinates();
                PublicKey::es256(key_id, x, y).expect("derived P-256 key is valid")
            }
        }
    }

    proptest! {
        // A key identifier is accepted exactly when the alphabet and the length
        // allow it, judged by an independent predicate over the bytes.
        #[test]
        fn key_id_accepts_exactly_the_alphabet_and_the_length(
            bytes in proptest::collection::vec(any::<u8>(), 0..=70),
        ) {
            let value: String = bytes.iter().map(|byte| char::from(*byte)).collect();
            let expected = !bytes.is_empty()
                && bytes.len() <= KEY_ID_MAX_LENGTH
                && bytes.iter().all(|byte| KEY_ID_ALPHABET.contains(byte));
            let parsed = KeyId::parse(&value);
            prop_assert_eq!(parsed.is_ok(), expected, "value bytes: {:?}", bytes);
            if let Ok(key_id) = parsed {
                prop_assert_eq!(key_id.as_str(), value.as_str());
                prop_assert_eq!(key_id.to_string(), value);
            }
        }

        // Every accepted identifier is accepted after a round trip through its
        // rendering.
        #[test]
        fn key_id_round_trips(key_id in key_id_strategy()) {
            let parsed = KeyId::parse(&key_id).expect("the generator emits a valid identifier");
            prop_assert_eq!(KeyId::parse(&parsed.to_string()), Ok(parsed));
        }

        // A set that names one identifier twice is refused, whatever the two
        // keys hold.
        #[test]
        fn a_duplicate_identifier_is_refused(
            first in public_key_strategy(),
            second in public_key_strategy(),
        ) {
            let duplicate =
                PublicKey::from_material(first.key_id().clone(), second.material().clone());
            let result = PublicKeySet::new(vec![first, duplicate]);
            prop_assert_eq!(result, Err(KeySetError::DuplicateKeyId));
        }

        // The published document parses back, preserves every member, keeps the
        // order of the keys, and carries no private member.
        #[test]
        fn jwks_round_trip_preserves_every_member(
            keys in proptest::collection::vec(public_key_strategy(), 1..=4),
        ) {
            let distinct: Vec<PublicKey> = {
                let mut collected: Vec<PublicKey> = Vec::new();
                for key in keys {
                    if !collected.iter().any(|earlier| earlier.key_id() == key.key_id()) {
                        collected.push(key);
                    }
                }
                collected
            };
            let set = PublicKeySet::new(distinct.clone())
                .expect("the generator emits a non-empty set with distinct identifiers");
            let rendered = set.to_jwks_json();
            let document: serde_json::Value =
                serde_json::from_str(&rendered).expect("the rendered document is JSON");
            let entries = document["keys"]
                .as_array()
                .expect("the document carries a keys array");
            prop_assert_eq!(entries.len(), distinct.len());

            for (entry, key) in entries.iter().zip(distinct.iter()) {
                let entry = entry.as_object().expect("an entry is a JSON object");
                prop_assert_eq!(entry["kty"].as_str(), Some(key.algorithm().key_type()));
                prop_assert_eq!(entry.get("crv").and_then(serde_json::Value::as_str), key.algorithm().curve());
                prop_assert_eq!(entry["use"].as_str(), Some("sig"));
                prop_assert_eq!(entry["alg"].as_str(), Some(key.algorithm().name()));
                prop_assert_eq!(entry["kid"].as_str(), Some(key.key_id().as_str()));
                for private in PRIVATE_JWK_MEMBERS {
                    prop_assert!(!entry.contains_key(private), "the entry carries {}", private);
                }
                if let Some((expected_x, expected_y)) = key.p256_coordinates() {
                    prop_assert_eq!(entry.len(), 7, "EC entry carries exactly seven members");
                    let x = URL_SAFE_NO_PAD
                        .decode(entry["x"].as_str().expect("x is a string"))
                        .expect("x is unpadded base64url");
                    let y = URL_SAFE_NO_PAD
                        .decode(entry["y"].as_str().expect("y is a string"))
                        .expect("y is unpadded base64url");
                    prop_assert_eq!(x.as_slice(), expected_x.as_slice());
                    prop_assert_eq!(y.as_slice(), expected_y.as_slice());
                } else if let Some(expected_x) = key.ed25519_bytes() {
                    prop_assert_eq!(entry.len(), 6, "OKP entry carries exactly six members");
                    prop_assert!(!entry.contains_key("y"));
                    let x = URL_SAFE_NO_PAD
                        .decode(entry["x"].as_str().expect("x is a string"))
                        .expect("x is unpadded base64url");
                    prop_assert_eq!(x.as_slice(), expected_x.as_slice());
                } else {
                    prop_assert!(false, "unexpected algorithm material");
                }
            }
        }
    }

    #[test]
    fn accepts_the_alphabet_and_both_length_bounds() {
        assert!(KeyId::parse("a").is_ok());
        assert!(KeyId::parse("AZaz09._-").is_ok());
        assert!(KeyId::parse(&"k".repeat(KEY_ID_MAX_LENGTH)).is_ok());
    }

    #[test]
    fn refuses_the_empty_value_and_the_overlong_value() {
        assert_eq!(KeyId::parse(""), Err(KeyIdError::Empty));
        assert_eq!(
            KeyId::parse(&"k".repeat(KEY_ID_MAX_LENGTH + 1)),
            Err(KeyIdError::TooLong)
        );
    }

    #[test]
    fn refuses_every_character_outside_the_alphabet() {
        for value in ["a b", "a/b", "a+b", "a=b", "a\"b", "a\nb", "a\\b", "kéy"] {
            assert_eq!(
                KeyId::parse(value),
                Err(KeyIdError::ForbiddenCharacter),
                "the value {value:?} must be refused"
            );
        }
    }

    #[test]
    fn refuses_an_empty_key_set() {
        assert_eq!(PublicKeySet::new(Vec::new()), Err(KeySetError::Empty));
    }

    #[test]
    fn refuses_a_duplicate_identifier() {
        let first = test_es256_key("signing", 1);
        let second = test_es256_key("signing", 2);
        assert_eq!(
            PublicKeySet::new(vec![first, second]),
            Err(KeySetError::DuplicateKeyId)
        );
    }

    #[test]
    fn a_single_key_set_holds_the_key_it_was_built_from() {
        let key = test_es256_key("signing", 1);
        let set = PublicKeySet::single(key.clone());
        assert_eq!(set.keys(), &[key]);
    }

    #[test]
    fn preserves_the_publication_order() {
        let identifiers = ["first", "second", "third"];
        let keys: Vec<PublicKey> = identifiers
            .iter()
            .enumerate()
            .map(|(index, identifier)| test_es256_key(identifier, u8::try_from(index + 1).unwrap()))
            .collect();
        let set = PublicKeySet::new(keys).expect("a non-empty set of distinct identifiers");
        let order: Vec<&str> = set.keys().iter().map(|key| key.key_id().as_str()).collect();
        assert_eq!(order, identifiers);
    }

    #[test]
    fn algorithm_names_and_parsers_enforce_rfc_9864() {
        assert_eq!(Algorithm::Es256.name(), "ES256");
        assert_eq!(Algorithm::Es256.curve(), Some("P-256"));
        assert_eq!(Algorithm::Es256.key_type(), "EC");
        assert_eq!(Algorithm::Es384.name(), "ES384");
        assert_eq!(Algorithm::Es384.curve(), Some("P-384"));
        assert_eq!(Algorithm::Es384.key_type(), "EC");
        assert_eq!(Algorithm::Ed25519.name(), "Ed25519");
        assert_eq!(Algorithm::Ed25519.curve(), Some("Ed25519"));
        assert_eq!(Algorithm::Ed25519.key_type(), "OKP");
        assert_eq!(Algorithm::MlDsa65.name(), "ML-DSA-65");
        assert_eq!(Algorithm::MlDsa65.curve(), None);
        assert_eq!(Algorithm::MlDsa65.key_type(), "AKP");
        assert_eq!(Algorithm::parse_jws("ES256"), Some(Algorithm::Es256));
        assert_eq!(Algorithm::parse_jws("ES384"), Some(Algorithm::Es384));
        assert_eq!(Algorithm::parse_jws("Ed25519"), Some(Algorithm::Ed25519));
        assert_eq!(Algorithm::parse_jws("ML-DSA-44"), Some(Algorithm::MlDsa44));
        assert_eq!(Algorithm::parse_jws("ML-DSA-65"), Some(Algorithm::MlDsa65));
        assert_eq!(Algorithm::parse_jws("ML-DSA-87"), Some(Algorithm::MlDsa87));
        assert_eq!(Algorithm::parse_jws("EdDSA"), None);
        assert_eq!(Algorithm::parse_jws("none"), None);
        assert_eq!(
            Algorithm::parse_jws_verify("EdDSA"),
            Some(Algorithm::Ed25519)
        );
        assert_eq!(
            Algorithm::parse_jws_verify("ML-DSA-65"),
            Some(Algorithm::MlDsa65)
        );
        assert_eq!(Algorithm::parse_jws_verify("none"), None);
    }

    #[test]
    fn key_ring_enforces_all_four_rotation_invariants() {
        let t0 = Timestamp::from_millis(1_700_000_000_000);
        let t1 = Timestamp::from_millis(1_700_000_100_000);
        let lifetime = Lifetime::from_millis(300_000);
        let k1 = KeyId::parse("k1").unwrap();
        let k2 = KeyId::parse("k2").unwrap();

        let mut ring = KeyRing::new(vec![KeyEntry::new(
            test_es256_key("k1", 1),
            t0,
            KeyStatus::Active { activated_at: t0 },
        )])
        .expect("valid single-key ring");

        // Stage k2 and ed1: both appear in published JWKS while k1 stays active.
        ring.stage(test_es256_key("k2", 2), t0).unwrap();
        ring.stage(test_ed25519_key("ed1", 3), t0).unwrap();
        assert_eq!(ring.published_key_set().keys().len(), 3);
        assert_eq!(ring.active_key(Algorithm::Es256).unwrap().key_id(), &k1);
        assert!(ring.active_key(Algorithm::Ed25519).is_none());

        // Deactivating the sole active key fails closed with NoActiveKey.
        assert_eq!(
            ring.deactivate(&k1, t1, lifetime),
            Err(KeyRingError::NoActiveKey)
        );

        // Promote k2: k1 becomes VerifyOnly with retire_at = t1 + lifetime.
        ring.promote(&k2, t1, lifetime).unwrap();
        assert_eq!(ring.active_key(Algorithm::Es256).unwrap().key_id(), &k2);
        let expected_retire = t1.checked_add(lifetime).unwrap();
        assert_eq!(
            ring.entries()[0].status(),
            KeyStatus::VerifyOnly {
                deactivated_at: t1,
                retire_at: expected_retire,
            }
        );

        // Retiring active k2 or retiring k1 before retire_at is refused.
        assert_eq!(ring.retire(&k2, t1), Err(KeyRingError::CannotRetireActive));
        assert_eq!(
            ring.retire(&k1, Timestamp::from_millis(expected_retire.as_millis() - 1)),
            Err(KeyRingError::RetentionNotElapsed {
                retire_at: expected_retire
            })
        );

        // Retiring k1 at retire_at succeeds and removes it from published JWKS.
        ring.retire(&k1, expected_retire).unwrap();
        let published = ring.published_key_set();
        assert_eq!(published.keys().len(), 2);
        assert!(published.keys().iter().all(|k| k.key_id() != &k1));
        assert_eq!(
            ring.promote(&k1, expected_retire, lifetime),
            Err(KeyRingError::KeyAlreadyRetired)
        );

        // Cross-algorithm rotation: promote ed1 first, then deactivate k2.
        let ed1 = KeyId::parse("ed1").unwrap();
        ring.promote(&ed1, expected_retire, lifetime).unwrap();
        ring.deactivate(&k2, expected_retire, lifetime).unwrap();
        assert!(ring.active_key(Algorithm::Es256).is_none());
        assert_eq!(ring.active_key(Algorithm::Ed25519).unwrap().key_id(), &ed1);
        assert_eq!(
            ring.deactivate(&ed1, expected_retire, lifetime),
            Err(KeyRingError::NoActiveKey)
        );
    }

    #[test]
    fn jwk_thumbprint_validates_format_and_matches_crypto_vectors() {
        let es_key = carozo_crypto::Es256SigningKey::from_scalar([11_u8; 32]).unwrap();
        let (x, y) = es_key.public_key().coordinates();
        let es_pub = PublicKey::es256(KeyId::parse("es-1").unwrap(), x, y).unwrap();
        let es_jkt = JwkThumbprint::from_public_key(&es_pub);
        assert_eq!(es_jkt.as_str(), es_key.public_key().thumbprint());
        assert_eq!(JwkThumbprint::parse(es_jkt.as_str()), Ok(es_jkt.clone()));
        assert_eq!(es_jkt.to_string(), es_jkt.as_str());

        let ed_key = carozo_crypto::Ed25519SigningKey::from_seed([22_u8; 32]);
        let ed_pub = PublicKey::ed25519(
            KeyId::parse("ed-1").unwrap(),
            ed_key.public_key().as_bytes(),
        )
        .unwrap();
        let ed_jkt = JwkThumbprint::from_public_key(&ed_pub);
        assert_eq!(ed_jkt.as_str(), ed_key.public_key().thumbprint());
        assert_ne!(es_jkt, ed_jkt);

        // Off-curve P-256 and weak Ed25519 points fail at construction.
        assert_eq!(
            PublicKey::es256(KeyId::parse("bad-ec").unwrap(), [1_u8; 32], [2_u8; 32]),
            Err(JwkError::InvalidKeyMaterial)
        );
        assert_eq!(
            PublicKeyMaterial::p256([0_u8; 32], [0_u8; 32]),
            Err(JwkError::InvalidKeyMaterial)
        );
        let mut identity = [0_u8; 32];
        identity[0] = 1;
        assert_eq!(
            PublicKey::ed25519(KeyId::parse("bad-ed").unwrap(), identity),
            Err(JwkError::InvalidKeyMaterial)
        );
        assert_eq!(
            PublicKeyMaterial::ed25519(identity),
            Err(JwkError::InvalidKeyMaterial)
        );

        // Non-canonical and wrong-length thumbprint strings fail parse.
        for bad in [
            "",
            "short",
            &format!("{}=", es_jkt.as_str()),
            &"A".repeat(44),
        ] {
            assert_eq!(
                JwkThumbprint::parse(bad),
                Err(JwkThumbprintError::Malformed)
            );
        }
    }

    #[test]
    fn client_public_key_set_parses_es256_and_ed25519_and_enforces_selection() {
        let es_key = carozo_crypto::Es256SigningKey::from_scalar([3_u8; 32]).unwrap();
        let (x, y) = es_key.public_key().coordinates();
        let es_pub = PublicKey::es256(KeyId::parse("svc-ec").unwrap(), x, y).unwrap();

        let ed_key = carozo_crypto::Ed25519SigningKey::from_seed([4_u8; 32]);
        let ed_pub = PublicKey::ed25519(
            KeyId::parse("svc-ed").unwrap(),
            ed_key.public_key().as_bytes(),
        )
        .unwrap();

        let set = ClientPublicKeySet::new(vec![es_pub.clone(), ed_pub.clone()]).unwrap();
        let json = set.to_jwks_json();
        let reparsed = ClientPublicKeySet::parse_jwks_json(&json).unwrap();
        assert_eq!(reparsed, set);

        // Selection by kid checks exact kid and algorithm.
        assert_eq!(
            reparsed.select(Some(es_pub.key_id()), Algorithm::Es256),
            Some(&es_pub)
        );
        assert_eq!(
            reparsed.select(Some(es_pub.key_id()), Algorithm::Ed25519),
            None
        );

        // Selection without kid succeeds when one key matches the algorithm.
        assert_eq!(reparsed.select(None, Algorithm::Es256), Some(&es_pub));
        assert_eq!(reparsed.select(None, Algorithm::Ed25519), Some(&ed_pub));

        // Adding a second ES256 key makes omitted-kid ES256 selection ambiguous.
        let es_key_2 = carozo_crypto::Es256SigningKey::from_scalar([5_u8; 32]).unwrap();
        let (x2, y2) = es_key_2.public_key().coordinates();
        let es_pub_2 = PublicKey::es256(KeyId::parse("svc-ec-2").unwrap(), x2, y2).unwrap();
        let two_es = ClientPublicKeySet::new(vec![es_pub.clone(), es_pub_2]).unwrap();
        assert_eq!(two_es.select(None, Algorithm::Es256), None);
        assert_eq!(
            two_es.select(Some(es_pub.key_id()), Algorithm::Es256),
            Some(&es_pub)
        );
    }

    #[test]
    fn client_public_key_set_rejects_private_members_weak_keys_and_bounds() {
        let es_key = carozo_crypto::Es256SigningKey::from_scalar([7_u8; 32]).unwrap();
        let (x, y) = es_key.public_key().coordinates();
        let x_b64 = URL_SAFE_NO_PAD.encode(x);
        let y_b64 = URL_SAFE_NO_PAD.encode(y);

        // Every private JWK member must be refused.
        for member in PRIVATE_JWK_MEMBERS {
            let doc = format!(
                r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","kid":"k1","{member}":"AAAA"}}]}}"#
            );
            assert_eq!(
                ClientPublicKeySet::parse_jwks_json(&doc),
                Err(JwkError::PrivateMemberPresent),
                "private member {member} must fail"
            );
        }

        // Symmetric oct, RSA, wrong curve, wrong use, wrong alg, and off-curve points fail.
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(
                r#"{"keys":[{"kty":"oct","kid":"k1","alg":"HS256"}]}"#
            ),
            Err(JwkError::UnsupportedKeyType)
        );
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(
                r#"{"keys":[{"kty":"EC","crv":"P-521","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","kid":"k1"}]}"#
            ),
            Err(JwkError::UnsupportedCurve)
        );
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&format!(
                r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","kid":"k1","use":"enc"}}]}}"#
            )),
            Err(JwkError::UnsupportedUse)
        );
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&format!(
                r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","kid":"k1","alg":"none"}}]}}"#
            )),
            Err(JwkError::UnsupportedAlgorithm)
        );
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&format!(
                r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","kid":"k1","alg":"Ed25519"}}]}}"#
            )),
            Err(JwkError::UnsupportedAlgorithm)
        );
        let mut bad_y = y;
        bad_y[31] ^= 1;
        let bad_y_b64 = URL_SAFE_NO_PAD.encode(bad_y);
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&format!(
                r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{bad_y_b64}","kid":"k1"}}]}}"#
            )),
            Err(JwkError::InvalidKeyMaterial)
        );

        // Empty set, > 8 keys, duplicate kid, and duplicate JSON keys fail.
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(r#"{"keys":[]}"#),
            Err(JwkError::EmptyKeySet)
        );
        let dup_kid = format!(
            r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","kid":"same"}},{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","kid":"same"}}]}}"#
        );
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&dup_kid),
            Err(JwkError::DuplicateKeyId)
        );
        let dup_json = format!(
            r#"{{"keys":[{{"kty":"EC","kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","kid":"k1"}}]}}"#
        );
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&dup_json),
            Err(JwkError::Malformed)
        );

        let nine_keys: Vec<PublicKey> = (1_u8..=9)
            .map(|i| {
                let k = carozo_crypto::Es256SigningKey::from_scalar([i; 32]).unwrap();
                let (kx, ky) = k.public_key().coordinates();
                PublicKey::es256(KeyId::parse(&format!("k{i}")).unwrap(), kx, ky).unwrap()
            })
            .collect();
        assert_eq!(
            ClientPublicKeySet::new(nine_keys),
            Err(JwkError::TooManyKeys)
        );
    }

    #[test]
    fn es384_and_rfc9964_akp_jwks_round_trip_and_reject_invalid_members() {
        let es384_sk = carozo_crypto::Es384SigningKey::from_scalar([0x21_u8; 48]).unwrap();
        let (x384, y384) = es384_sk.public_key().coordinates();
        let p384_key = PublicKey::es384(KeyId::parse("es384-1").unwrap(), x384, y384).unwrap();

        let ml44_sk = carozo_crypto::MlDsaSigningKey::from_seed(
            carozo_crypto::MlDsaVariant::MlDsa44,
            [0x31; 32],
        );
        let ml65_sk = carozo_crypto::MlDsaSigningKey::from_seed(
            carozo_crypto::MlDsaVariant::MlDsa65,
            [0x32; 32],
        );
        let ml87_sk = carozo_crypto::MlDsaSigningKey::from_seed(
            carozo_crypto::MlDsaVariant::MlDsa87,
            [0x33; 32],
        );

        let ml44_key = PublicKey::ml_dsa(
            KeyId::parse("mldsa44-1").unwrap(),
            Algorithm::MlDsa44,
            ml44_sk.public_key().as_bytes(),
        )
        .unwrap();
        let ml65_key = PublicKey::ml_dsa(
            KeyId::parse("mldsa65-1").unwrap(),
            Algorithm::MlDsa65,
            ml65_sk.public_key().as_bytes(),
        )
        .unwrap();
        let ml87_key = PublicKey::ml_dsa(
            KeyId::parse("mldsa87-1").unwrap(),
            Algorithm::MlDsa87,
            ml87_sk.public_key().as_bytes(),
        )
        .unwrap();

        let set = ClientPublicKeySet::new(vec![
            p384_key.clone(),
            ml44_key.clone(),
            ml65_key.clone(),
            ml87_key.clone(),
        ])
        .unwrap();
        let rendered = set.to_jwks_json();
        let reparsed = ClientPublicKeySet::parse_jwks_json(&rendered).unwrap();
        assert_eq!(reparsed, set);

        // Verify AKP JSON shape carries `kty: "AKP"`, `alg`, `pub`, `use`, `kid` and no `crv`/`x`/`y`/`priv`.
        let doc: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        let akp = doc["keys"][2].as_object().unwrap();
        assert_eq!(akp["kty"], "AKP");
        assert_eq!(akp["alg"], "ML-DSA-65");
        assert_eq!(akp["use"], "sig");
        assert_eq!(akp["kid"], "mldsa65-1");
        assert!(akp.contains_key("pub"));
        assert!(!akp.contains_key("crv"));
        assert!(!akp.contains_key("x"));
        assert!(!akp.contains_key("y"));
        assert!(!akp.contains_key("priv"));

        // Verify RFC 9964 AKP thumbprint matches carozo-crypto directly.
        assert_eq!(
            JwkThumbprint::from_public_key(&ml65_key).as_str(),
            ml65_sk.public_key().thumbprint()
        );
        assert_eq!(
            JwkThumbprint::from_public_key(&p384_key).as_str(),
            es384_sk.public_key().thumbprint()
        );

        // Verify 8-key ML-DSA-87 client JWKS fits cleanly within MAX_CLIENT_JWKS_BYTES.
        let eight_ml87: Vec<PublicKey> = (1_u8..=8)
            .map(|i| {
                let sk = carozo_crypto::MlDsaSigningKey::from_seed(
                    carozo_crypto::MlDsaVariant::MlDsa87,
                    [i; 32],
                );
                PublicKey::ml_dsa(
                    KeyId::parse(&format!("ml87-{i}")).unwrap(),
                    Algorithm::MlDsa87,
                    sk.public_key().as_bytes(),
                )
                .unwrap()
            })
            .collect();
        let eight_set = ClientPublicKeySet::new(eight_ml87).unwrap();
        let eight_json = eight_set.to_jwks_json();
        assert!(eight_json.len() < MAX_CLIENT_JWKS_BYTES);
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&eight_json).unwrap(),
            eight_set
        );

        // Reject AKP with `priv`, missing `alg`, forbidden `crv`, or wrong-length `pub`.
        let pub65_b64 = URL_SAFE_NO_PAD.encode(ml65_sk.public_key().as_bytes());
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&format!(
                r#"{{"keys":[{{"kty":"AKP","alg":"ML-DSA-65","pub":"{pub65_b64}","priv":"AAAA","kid":"k1"}}]}}"#
            )),
            Err(JwkError::PrivateMemberPresent)
        );
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&format!(
                r#"{{"keys":[{{"kty":"AKP","pub":"{pub65_b64}","kid":"k1"}}]}}"#
            )),
            Err(JwkError::UnsupportedAlgorithm)
        );
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&format!(
                r#"{{"keys":[{{"kty":"AKP","alg":"ML-DSA-65","crv":"P-256","pub":"{pub65_b64}","kid":"k1"}}]}}"#
            )),
            Err(JwkError::InvalidKeyMaterial)
        );
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&format!(
                r#"{{"keys":[{{"kty":"AKP","alg":"ML-DSA-44","pub":"{pub65_b64}","kid":"k1"}}]}}"#
            )),
            Err(JwkError::InvalidKeyMaterial)
        );

        // RFC 7517 section 4.3 / RFC 9964 section 3 `key_ops` validation.
        assert!(
            ClientPublicKeySet::parse_jwks_json(&format!(
                r#"{{"keys":[{{"kty":"AKP","alg":"ML-DSA-65","pub":"{pub65_b64}","key_ops":["verify"],"kid":"k1"}}]}}"#
            ))
            .is_ok()
        );
        for bad_ops in [
            r#"["encrypt"]"#,
            r#"["sign"]"#,
            r#"["verify","sign"]"#,
            r#"["verify","verify"]"#,
            r#"[]"#,
            r#""verify""#,
        ] {
            assert_eq!(
                ClientPublicKeySet::parse_jwks_json(&format!(
                    r#"{{"keys":[{{"kty":"AKP","alg":"ML-DSA-65","pub":"{pub65_b64}","key_ops":{bad_ops},"kid":"k1"}}]}}"#
                )),
                Err(JwkError::UnsupportedUse),
                "key_ops={bad_ops} must fail closed"
            );
        }
    }

    #[test]
    fn client_public_key_validity_windows_parse_serialize_and_enforce_time_bounds() {
        let sk = carozo_crypto::Es256SigningKey::from_scalar([41u8; 32]).unwrap();
        let (x, y) = sk.public_key().coordinates();
        let x_b64 = URL_SAFE_NO_PAD.encode(x);
        let y_b64 = URL_SAFE_NO_PAD.encode(y);

        // Inverted and zero-length windows are refused.
        let base_key = PublicKey::es256(KeyId::parse("k1").unwrap(), x, y).unwrap();
        assert_eq!(
            base_key.clone().with_validity(
                Some(Timestamp::from_millis(2_000_000)),
                Some(Timestamp::from_millis(2_000_000))
            ),
            Err(JwkError::InvalidValidityWindow)
        );
        assert_eq!(
            base_key.clone().with_validity(
                Some(Timestamp::from_millis(3_000_000)),
                Some(Timestamp::from_millis(2_000_000))
            ),
            Err(JwkError::InvalidValidityWindow)
        );

        let valid_key = base_key
            .with_validity(
                Some(Timestamp::from_millis(1_700_000_000_000)),
                Some(Timestamp::from_millis(1_700_003_600_000)),
            )
            .expect("valid window");
        assert!(!valid_key.is_valid_at(Timestamp::from_millis(1_699_999_999_999)));
        assert!(valid_key.is_valid_at(Timestamp::from_millis(1_700_000_000_000)));
        assert!(!valid_key.is_valid_at(Timestamp::from_millis(1_700_003_600_000)));

        let set = ClientPublicKeySet::new(vec![valid_key]).unwrap();
        let json = set.to_jwks_json();
        let reparsed = ClientPublicKeySet::parse_jwks_json(&json).expect("round-trips nbf/exp");
        assert_eq!(reparsed, set);

        assert!(
            set.select_at(
                Some(&KeyId::parse("k1").unwrap()),
                Algorithm::Es256,
                Timestamp::from_millis(1_700_000_500_000)
            )
            .is_some()
        );
        assert!(
            set.select_at(
                Some(&KeyId::parse("k1").unwrap()),
                Algorithm::Es256,
                Timestamp::from_millis(1_700_003_600_000)
            )
            .is_none()
        );

        // JSON with inverted nbf >= exp is rejected.
        let bad_json = format!(
            r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","alg":"ES256","kid":"k1","nbf":2000,"exp":1000}}]}}"#
        );
        assert_eq!(
            ClientPublicKeySet::parse_jwks_json(&bad_json),
            Err(JwkError::InvalidValidityWindow)
        );
    }
}
