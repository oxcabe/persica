//! RFC 9052 and RFC 9053 `COSE_Key` parsing, encoding, and verification.
//!
//! WebAuthn authenticators publish passkey public keys as CBOR Object Signing
//! and Encryption (`COSE_Key`) maps inside `authenticatorData`. This module
//! parses, validates, canonically encodes, and verifies assertion signatures
//! for the two passkey algorithms that this server supports: ES256 (`-7`,
//! NIST P-256) and EdDSA (`-8`, Ed25519).
//!
//! # Security invariant
//!
//! Every accepted key passes curve membership and canonical encoding checks in
//! `carozo_crypto` before parsing succeeds, so off-curve P-256 points, small-order
//! Ed25519 points, and non-canonical Ed25519 encodings are refused at the
//! boundary. Private key parameters (`d`, label `-4`) are refused so that
//! private key material is never accepted as a public key. No error variant
//! retains raw input bytes or key coordinates.

use core::hash::{Hash, Hasher};

use carozo_crypto::{
    ED25519_KEY_LENGTH, ED25519_SIGNATURE_LENGTH, Ed25519PublicKey, Es256PublicKey,
};
use thiserror::Error;

use crate::cbor::{self, CborError, CborValue};

/// COSE common parameter label for key type (`kty`, RFC 9052 section 7.1).
const COSE_LABEL_KTY: i128 = 1;
/// COSE common parameter label for algorithm (`alg`, RFC 9052 section 7.1).
const COSE_LABEL_ALG: i128 = 3;
/// COSE key parameter label for elliptic curve (`crv`, RFC 9053 section 7.1).
const COSE_LABEL_CRV: i128 = -1;
/// COSE key parameter label for the `x` coordinate or public key bytes.
const COSE_LABEL_X: i128 = -2;
/// COSE key parameter label for the `y` coordinate of an `EC2` key.
const COSE_LABEL_Y: i128 = -3;
/// COSE key parameter label for the private key (`d`), forbidden in public
/// keys.
const COSE_LABEL_D: i128 = -4;

/// COSE key type `OKP` (Octet Key Pair, RFC 9053 section 7).
const COSE_KTY_OKP: i128 = 1;
/// COSE key type `EC2` (Elliptic Curve Keys with `x` and `y`, RFC 9053
/// section 7).
const COSE_KTY_EC2: i128 = 2;

/// COSE algorithm identifier for ECDSA with SHA-256 (`ES256`, RFC 9053).
pub const COSE_ALG_ES256: i64 = -7;
/// COSE algorithm identifier for EdDSA (`EdDSA`, RFC 9053).
pub const COSE_ALG_EDDSA: i64 = -8;

/// COSE elliptic curve identifier for NIST P-256 (`P-256`, RFC 9053 section
/// 7.1).
const COSE_CRV_P256: i128 = 1;
/// COSE elliptic curve identifier for Ed25519 (`Ed25519`, RFC 9053 section
/// 7.1).
const COSE_CRV_ED25519: i128 = 6;

/// Length of a P-256 affine coordinate, in bytes.
const P256_COORDINATE_LENGTH: usize = 32;

/// A supported WebAuthn passkey COSE signature algorithm.
///
/// # Security invariant
///
/// The enum is closed to the two elliptic-curve algorithms that this server
/// accepts (`ES256` and `Ed25519`), so weaker or legacy algorithms such as
/// RS256 and SHA-1 are unrepresentable.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum PasskeyAlgorithm {
    /// ECDSA with SHA-256 over NIST P-256 (COSE algorithm `-7`).
    Es256,
    /// EdDSA over Ed25519 (COSE algorithm `-8`).
    Ed25519,
}

impl PasskeyAlgorithm {
    /// Returns the registered IANA COSE algorithm identifier.
    ///
    /// # Security invariant
    ///
    /// Returns `-7` for [`PasskeyAlgorithm::Es256`] and `-8` for
    /// [`PasskeyAlgorithm::Ed25519`].
    #[must_use]
    pub const fn cose_id(self) -> i64 {
        match self {
            Self::Es256 => COSE_ALG_ES256,
            Self::Ed25519 => COSE_ALG_EDDSA,
        }
    }

    /// Converts a registered IANA COSE algorithm identifier to a supported
    /// passkey algorithm.
    ///
    /// # Security invariant
    ///
    /// Refuses every identifier other than `-7` and `-8` by returning `None`.
    #[must_use]
    pub const fn from_cose_id(id: i64) -> Option<Self> {
        match id {
            COSE_ALG_ES256 => Some(Self::Es256),
            COSE_ALG_EDDSA => Some(Self::Ed25519),
            _ => None,
        }
    }

    /// Returns the canonical storage and API label for this algorithm.
    ///
    /// # Security invariant
    ///
    /// Returns `"ES256"` or `"Ed25519"` and never an arbitrary string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Ed25519 => "Ed25519",
        }
    }

    /// Parses a canonical passkey algorithm label (`"ES256"` or `"Ed25519"`).
    ///
    /// # Security invariant
    ///
    /// Refuses every label other than the two closed algorithm names.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ES256" => Some(Self::Es256),
            "Ed25519" => Some(Self::Ed25519),
            _ => None,
        }
    }
}

/// Sealed two-variant inner representation for WebAuthn passkey public keys,
/// making unsupported JWS algorithms (`ES384`, `ML-DSA`) unrepresentable at
/// compile time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SealedPasskeyKey {
    P256(Es256PublicKey),
    Ed25519(Ed25519PublicKey),
}

impl Hash for SealedPasskeyKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            SealedPasskeyKey::P256(key) => {
                0_u8.hash(state);
                let (x, y) = key.coordinates();
                x.hash(state);
                y.hash(state);
            }
            SealedPasskeyKey::Ed25519(key) => {
                1_u8.hash(state);
                key.as_bytes().hash(state);
            }
        }
    }
}

/// A validated WebAuthn passkey public key parsed from a `COSE_Key` map.
///
/// # Security invariant
///
/// Every constructor validates curve membership and canonical point encoding
/// through `carozo_crypto`, so off-curve P-256 coordinates, the point at
/// infinity, non-canonical Ed25519 encodings, and small-order Ed25519 points
/// are unrepresentable.
///
/// ```compile_fail,E0423
/// # use carozo::PasskeyPublicKey;
/// // Internal representation is sealed so unvalidated points cannot be constructed.
/// let _forged = PasskeyPublicKey::Es256 { x: [1_u8; 32], y: [2_u8; 32] };
/// ```
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct PasskeyPublicKey(SealedPasskeyKey);

impl PasskeyPublicKey {
    /// Validates and constructs a NIST P-256 (`ES256`, COSE `-7`) passkey
    /// public key from thirty-two-byte big-endian affine coordinates.
    ///
    /// # Security invariant
    ///
    /// Validates on-curve P-256 point membership through
    /// [`Es256PublicKey::from_sec1_uncompressed`], refusing off-curve points
    /// and the point at infinity.
    ///
    /// # Errors
    ///
    /// Returns [`CoseKeyError::InvalidPublicKey`] when `(x, y)` is not a valid
    /// P-256 curve point.
    pub fn es256(
        x: [u8; P256_COORDINATE_LENGTH],
        y: [u8; P256_COORDINATE_LENGTH],
    ) -> Result<Self, CoseKeyError> {
        let mut sec1 = [0_u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&x);
        sec1[33..65].copy_from_slice(&y);
        Es256PublicKey::from_sec1_uncompressed(&sec1)
            .map(|key| Self(SealedPasskeyKey::P256(key)))
            .map_err(|_| CoseKeyError::InvalidPublicKey)
    }

    /// Validates and constructs an Ed25519 (`EdDSA`, COSE `-8`) passkey public
    /// key from thirty-two canonical compressed Edwards bytes.
    ///
    /// # Security invariant
    ///
    /// Rejects non-canonical encodings and small-order weak points through
    /// [`Ed25519PublicKey::from_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`CoseKeyError::InvalidPublicKey`] when `bytes` does not encode
    /// a valid non-weak Ed25519 point.
    pub fn ed25519(bytes: [u8; ED25519_KEY_LENGTH]) -> Result<Self, CoseKeyError> {
        Ed25519PublicKey::from_bytes(&bytes)
            .map(|key| Self(SealedPasskeyKey::Ed25519(key)))
            .map_err(|_| CoseKeyError::InvalidPublicKey)
    }

    /// Parses and cryptographically validates a [`PasskeyPublicKey`] from a
    /// decoded CBOR value.
    ///
    /// # Security invariant
    ///
    /// Enforces exact `kty`, `alg`, and `crv` agreement, rejects private key
    /// parameter `d`, rejects compressed or non-32-byte coordinates, and
    /// validates the elliptic-curve point through `carozo_crypto`.
    ///
    /// # Errors
    ///
    /// Returns [`CoseKeyError`] when `value` is not a map, omits a required
    /// field, names an unsupported key type, algorithm, or curve, carries
    /// malformed coordinate bytes, or fails cryptographic point validation.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CoseKeyError> {
        if value.as_map().is_none() {
            return Err(CoseKeyError::NotAMap);
        }
        if value.map_get_int(COSE_LABEL_D).is_some() {
            return Err(CoseKeyError::InvalidPublicKey);
        }

        let kty = require_int_field(value, COSE_LABEL_KTY, CoseKeyError::InvalidKeyType)?;
        if kty != COSE_KTY_EC2 && kty != COSE_KTY_OKP {
            return Err(CoseKeyError::InvalidKeyType);
        }

        let alg = require_int_field(value, COSE_LABEL_ALG, CoseKeyError::UnsupportedAlgorithm)?;

        match (kty, alg) {
            (COSE_KTY_EC2, id) if id == i128::from(COSE_ALG_ES256) => {
                let crv = require_int_field(value, COSE_LABEL_CRV, CoseKeyError::UnsupportedCurve)?;
                if crv != COSE_CRV_P256 {
                    return Err(CoseKeyError::UnsupportedCurve);
                }
                let x = require_32_byte_field(value, COSE_LABEL_X)?;
                let y = require_32_byte_field(value, COSE_LABEL_Y)?;
                Self::es256(x, y)
            }
            (COSE_KTY_OKP, id) if id == i128::from(COSE_ALG_EDDSA) => {
                let crv = require_int_field(value, COSE_LABEL_CRV, CoseKeyError::UnsupportedCurve)?;
                if crv != COSE_CRV_ED25519 {
                    return Err(CoseKeyError::UnsupportedCurve);
                }
                if value.map_get_int(COSE_LABEL_Y).is_some() {
                    return Err(CoseKeyError::InvalidCoordinate);
                }
                let x = require_32_byte_field(value, COSE_LABEL_X)?;
                Self::ed25519(x)
            }
            _ => Err(CoseKeyError::UnsupportedAlgorithm),
        }
    }

    /// Returns the COSE signature algorithm for this public key.
    ///
    /// # Security invariant
    ///
    /// The returned algorithm always matches the validated key variant, so
    /// algorithm confusion between `ES256` and `Ed25519` cannot occur.
    #[must_use]
    pub const fn algorithm(&self) -> PasskeyAlgorithm {
        match self.0 {
            SealedPasskeyKey::P256(_) => PasskeyAlgorithm::Es256,
            SealedPasskeyKey::Ed25519(_) => PasskeyAlgorithm::Ed25519,
        }
    }

    /// Returns the 32-byte `x` member (P-256 `x` coordinate or compressed
    /// Ed25519 public key).
    #[must_use]
    pub fn x(&self) -> [u8; 32] {
        match self.0 {
            SealedPasskeyKey::P256(key) => key.coordinates().0,
            SealedPasskeyKey::Ed25519(key) => key.as_bytes(),
        }
    }

    /// Returns the 32-byte `y` coordinate when this passkey is P-256.
    #[must_use]
    pub fn y(&self) -> Option<[u8; P256_COORDINATE_LENGTH]> {
        match self.0 {
            SealedPasskeyKey::P256(key) => Some(key.coordinates().1),
            SealedPasskeyKey::Ed25519(_) => None,
        }
    }

    /// Returns the affine `(x, y)` coordinates when this passkey is P-256.
    #[must_use]
    pub fn p256_coordinates(
        &self,
    ) -> Option<([u8; P256_COORDINATE_LENGTH], [u8; P256_COORDINATE_LENGTH])> {
        match self.0 {
            SealedPasskeyKey::P256(key) => Some(key.coordinates()),
            SealedPasskeyKey::Ed25519(_) => None,
        }
    }

    /// Returns the 32-byte compressed Ed25519 public key when this passkey is
    /// Ed25519.
    #[must_use]
    pub fn as_bytes(&self) -> Option<[u8; ED25519_KEY_LENGTH]> {
        match self.0 {
            SealedPasskeyKey::P256(_) => None,
            SealedPasskeyKey::Ed25519(key) => Some(key.as_bytes()),
        }
    }

    /// Encodes this public key as a canonical RFC 8949 deterministic CBOR
    /// `COSE_Key` map.
    ///
    /// Map keys are emitted in deterministic bytewise order (`1`, `3`, `-1`,
    /// `-2`, and `-3` for `ES256`), which satisfies both RFC 8949 section
    /// 4.2.1 and CTAP2 canonical CBOR.
    ///
    /// # Security invariant
    ///
    /// Emits only public key parameters with fixed thirty-two-byte coordinates
    /// and never includes a private scalar.
    #[must_use]
    pub fn encode_cose(&self) -> Vec<u8> {
        let map = match self.0 {
            SealedPasskeyKey::P256(key) => {
                let (x, y) = key.coordinates();
                CborValue::Map(vec![
                    (
                        CborValue::Unsigned(COSE_LABEL_KTY as u64),
                        CborValue::Unsigned(COSE_KTY_EC2 as u64),
                    ),
                    (
                        CborValue::Unsigned(COSE_LABEL_ALG as u64),
                        CborValue::Negative(i128::from(COSE_ALG_ES256)),
                    ),
                    (
                        CborValue::Negative(COSE_LABEL_CRV),
                        CborValue::Unsigned(COSE_CRV_P256 as u64),
                    ),
                    (
                        CborValue::Negative(COSE_LABEL_X),
                        CborValue::Bytes(x.to_vec()),
                    ),
                    (
                        CborValue::Negative(COSE_LABEL_Y),
                        CborValue::Bytes(y.to_vec()),
                    ),
                ])
            }
            SealedPasskeyKey::Ed25519(key) => {
                let bytes = key.as_bytes();
                CborValue::Map(vec![
                    (
                        CborValue::Unsigned(COSE_LABEL_KTY as u64),
                        CborValue::Unsigned(COSE_KTY_OKP as u64),
                    ),
                    (
                        CborValue::Unsigned(COSE_LABEL_ALG as u64),
                        CborValue::Negative(i128::from(COSE_ALG_EDDSA)),
                    ),
                    (
                        CborValue::Negative(COSE_LABEL_CRV),
                        CborValue::Unsigned(COSE_CRV_ED25519 as u64),
                    ),
                    (
                        CborValue::Negative(COSE_LABEL_X),
                        CborValue::Bytes(bytes.to_vec()),
                    ),
                ])
            }
        };
        cbor::encode(&map).expect("COSE_Key map holds valid canonical entries")
    }

    /// Verifies a WebAuthn assertion signature over `message`.
    ///
    /// For P-256 (`ES256`) passkeys, `signature` must be a strictly canonical
    /// ASN.1 DER ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`). For
    /// Ed25519 (`EdDSA`) passkeys, `signature` must be a sixty-four-byte
    /// RFC 8032 signature verified with strict cofactorless checks.
    ///
    /// # Security invariant
    ///
    /// Uses the pre-validated `carozo_crypto` public key directly; non-canonical
    /// DER encodings, wrong signature lengths, and invalid curve signatures all
    /// return `false`.
    #[must_use]
    pub fn verify_assertion(&self, message: &[u8], signature: &[u8]) -> bool {
        match self.0 {
            SealedPasskeyKey::P256(key) => key.verify_der(message, signature),
            SealedPasskeyKey::Ed25519(key) => {
                let Ok(sig_bytes): Result<[u8; ED25519_SIGNATURE_LENGTH], _> = signature.try_into()
                else {
                    return false;
                };
                key.verify(message, &sig_bytes)
            }
        }
    }
}

/// The reason that `COSE_Key` parsing failed.
///
/// # Security invariant
///
/// No variant carries raw CBOR bytes, field values, or key material, so
/// returning or logging this error cannot disclose unparsed payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum CoseKeyError {
    /// The top-level CBOR item is not a map.
    #[error("the COSE key is not a CBOR map")]
    NotAMap,
    /// The `kty` parameter is not a supported COSE key type.
    #[error("the COSE key type is not supported")]
    InvalidKeyType,
    /// The `alg` parameter is not supported or does not match `kty`.
    #[error("the COSE algorithm is not supported")]
    UnsupportedAlgorithm,
    /// The `crv` parameter is not a supported elliptic curve for `kty`.
    #[error("the COSE elliptic curve is not supported")]
    UnsupportedCurve,
    /// A coordinate field is not a thirty-two-byte byte string, or an
    /// unexpected coordinate field is present.
    #[error("the COSE key coordinate is invalid")]
    InvalidCoordinate,
    /// The public key bytes fail cryptographic point validation or include a
    /// private key parameter.
    #[error("the COSE public key failed cryptographic validation")]
    InvalidPublicKey,
    /// A required `COSE_Key` parameter is missing.
    #[error("a required COSE key parameter is missing")]
    MissingField,
    /// Underlying CBOR decoding failed.
    #[error("the COSE key contains malformed CBOR: {0}")]
    MalformedCbor(#[from] CborError),
}

/// Parses one complete `COSE_Key` from `cbor_bytes` and refuses trailing bytes.
///
/// # Security invariant
///
/// Decodes with [`cbor::decode_exact`] and validates curve membership through
/// [`PasskeyPublicKey::from_cbor`], so trailing bytes, duplicate CBOR map keys,
/// unsupported algorithms, and invalid curve points are all refused.
///
/// # Errors
///
/// Returns [`CoseKeyError::MalformedCbor`] when CBOR decoding fails or trailing
/// bytes remain, and another [`CoseKeyError`] variant when `COSE_Key` semantic
/// or cryptographic validation fails.
pub fn parse_cose_key(cbor_bytes: &[u8]) -> Result<PasskeyPublicKey, CoseKeyError> {
    let value = cbor::decode_exact(cbor_bytes)?;
    PasskeyPublicKey::from_cbor(&value)
}

/// Parses one `COSE_Key` from the start of `bytes` and returns the validated
/// key together with the unconsumed trailing bytes.
///
/// WebAuthn `authenticatorData` places `credentialPublicKey` immediately before
/// optional CBOR extensions or EOF, so this function consumes exactly one CBOR
/// map and leaves any remaining slice intact for the caller.
///
/// # Security invariant
///
/// Decodes with [`cbor::decode_prefix`] and validates curve membership through
/// [`PasskeyPublicKey::from_cbor`].
///
/// # Errors
///
/// Returns [`CoseKeyError::MalformedCbor`] when leading CBOR decoding fails,
/// and another [`CoseKeyError`] variant when `COSE_Key` semantic or
/// cryptographic validation fails.
pub fn parse_cose_key_prefix(bytes: &[u8]) -> Result<(PasskeyPublicKey, &[u8]), CoseKeyError> {
    let (value, rest) = cbor::decode_prefix(bytes)?;
    let key = PasskeyPublicKey::from_cbor(&value)?;
    Ok((key, rest))
}

/// Extracts a required integer parameter from a CBOR map.
fn require_int_field(
    map: &CborValue,
    label: i128,
    wrong_type_error: CoseKeyError,
) -> Result<i128, CoseKeyError> {
    let field = map.map_get_int(label).ok_or(CoseKeyError::MissingField)?;
    field.as_int().ok_or(wrong_type_error)
}

/// Extracts a required thirty-two-byte byte string parameter from a CBOR map.
fn require_32_byte_field(map: &CborValue, label: i128) -> Result<[u8; 32], CoseKeyError> {
    let field = map.map_get_int(label).ok_or(CoseKeyError::MissingField)?;
    let bytes = field.as_bytes().ok_or(CoseKeyError::InvalidCoordinate)?;
    bytes
        .try_into()
        .map_err(|_| CoseKeyError::InvalidCoordinate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use carozo_crypto::{Ed25519SigningKey, Es256SigningKey};
    use proptest::prelude::*;

    fn sample_es256_signing_key() -> Es256SigningKey {
        Es256SigningKey::from_scalar([0x11_u8; 32]).expect("nonzero P-256 scalar is valid")
    }

    fn sample_ed25519_signing_key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed([0x22_u8; 32])
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert!(hex.len().is_multiple_of(2));
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
            .collect()
    }

    #[test]
    fn es256_cose_key_round_trips_and_verifies_der_assertions() {
        let signing = sample_es256_signing_key();
        let (x, y) = signing.public_key().coordinates();
        let key = PasskeyPublicKey::es256(x, y).expect("valid P-256 passkey");
        assert_eq!(key.algorithm(), PasskeyAlgorithm::Es256);
        assert_eq!(key.x(), x);
        assert_eq!(key.y(), Some(y));
        assert_eq!(key.p256_coordinates(), Some((x, y)));
        assert_eq!(key.as_bytes(), None);
        assert_eq!(PasskeyAlgorithm::Es256.cose_id(), -7);
        assert_eq!(
            PasskeyAlgorithm::from_cose_id(-7),
            Some(PasskeyAlgorithm::Es256)
        );

        let encoded = key.encode_cose();
        let parsed = parse_cose_key(&encoded).expect("canonical ES256 COSE_Key parses");
        assert_eq!(parsed, key);

        // Prefix parsing leaves trailing extension bytes intact.
        let mut with_tail = encoded.clone();
        with_tail.extend_from_slice(&[0xa1, 0x61, b'x', 0xf5]);
        assert_eq!(
            parse_cose_key(&with_tail),
            Err(CoseKeyError::MalformedCbor(CborError::TrailingBytes))
        );
        let (prefix_key, rest) =
            parse_cose_key_prefix(&with_tail).expect("prefix ES256 COSE_Key parses");
        assert_eq!(prefix_key, key);
        assert_eq!(rest, &[0xa1, 0x61, b'x', 0xf5]);

        // Assertion verification accepts valid DER and rejects tampered or raw
        // non-DER signatures.
        let message = b"authenticatorData||clientDataHash";
        let der_sig = signing.sign_der(message);
        assert!(parsed.verify_assertion(message, &der_sig));
        assert!(!parsed.verify_assertion(b"other message", &der_sig));

        let mut tampered_der = der_sig;
        let last = tampered_der.len() - 1;
        tampered_der[last] ^= 0x01;
        assert!(!parsed.verify_assertion(message, &tampered_der));

        let raw_sig = signing.sign(message);
        assert!(!parsed.verify_assertion(message, &raw_sig));
    }

    #[test]
    fn ed25519_cose_key_round_trips_and_verifies_assertions() {
        let signing = sample_ed25519_signing_key();
        let x = signing.public_key().as_bytes();
        let key = PasskeyPublicKey::ed25519(x).expect("valid Ed25519 passkey");
        assert_eq!(key.algorithm(), PasskeyAlgorithm::Ed25519);
        assert_eq!(key.x(), x);
        assert_eq!(key.y(), None);
        assert_eq!(key.p256_coordinates(), None);
        assert_eq!(key.as_bytes(), Some(x));
        assert_eq!(PasskeyAlgorithm::Ed25519.cose_id(), -8);
        assert_eq!(
            PasskeyAlgorithm::from_cose_id(-8),
            Some(PasskeyAlgorithm::Ed25519)
        );
        assert_eq!(PasskeyAlgorithm::from_cose_id(-257), None);

        let encoded = key.encode_cose();
        let parsed = parse_cose_key(&encoded).expect("canonical Ed25519 COSE_Key parses");
        assert_eq!(parsed, key);

        let mut with_tail = encoded;
        with_tail.extend_from_slice(&[0xde, 0xad]);
        let (prefix_key, rest) =
            parse_cose_key_prefix(&with_tail).expect("prefix Ed25519 COSE_Key parses");
        assert_eq!(prefix_key, key);
        assert_eq!(rest, &[0xde, 0xad]);

        let message = b"authenticatorData||clientDataHash";
        let sig = signing.sign(message);
        assert!(parsed.verify_assertion(message, &sig));
        assert!(!parsed.verify_assertion(b"other message", &sig));
        assert!(!parsed.verify_assertion(message, &sig[..63]));

        let mut tampered = sig;
        tampered[0] ^= 0x80;
        assert!(!parsed.verify_assertion(message, &tampered));
    }

    #[test]
    fn off_curve_p256_and_weak_ed25519_keys_are_rejected() {
        let (x, mut bad_y) = sample_es256_signing_key().public_key().coordinates();
        bad_y[31] ^= 0x01;
        assert_eq!(
            PasskeyPublicKey::es256(x, bad_y),
            Err(CoseKeyError::InvalidPublicKey)
        );
        let off_curve_cbor = cbor::encode(&CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(2)),
            (CborValue::Unsigned(3), CborValue::Negative(-7)),
            (CborValue::Negative(-1), CborValue::Unsigned(1)),
            (CborValue::Negative(-2), CborValue::Bytes(x.to_vec())),
            (CborValue::Negative(-3), CborValue::Bytes(bad_y.to_vec())),
        ]))
        .expect("valid CBOR map");
        assert_eq!(
            parse_cose_key(&off_curve_cbor),
            Err(CoseKeyError::InvalidPublicKey)
        );

        // Point at infinity (0, 0) fails P-256 point validation.
        assert_eq!(
            PasskeyPublicKey::es256([0_u8; 32], [0_u8; 32]),
            Err(CoseKeyError::InvalidPublicKey)
        );
        let zeros_cbor = cbor::encode(&CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(2)),
            (CborValue::Unsigned(3), CborValue::Negative(-7)),
            (CborValue::Negative(-1), CborValue::Unsigned(1)),
            (CborValue::Negative(-2), CborValue::Bytes(vec![0_u8; 32])),
            (CborValue::Negative(-3), CborValue::Bytes(vec![0_u8; 32])),
        ]))
        .expect("valid CBOR map");
        assert_eq!(
            parse_cose_key(&zeros_cbor),
            Err(CoseKeyError::InvalidPublicKey)
        );

        // Weak (small-order identity and order-2) Ed25519 keys fail validation.
        let identity: [u8; 32] =
            decode_hex("0100000000000000000000000000000000000000000000000000000000000000")
                .try_into()
                .unwrap();
        let order2: [u8; 32] =
            decode_hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
                .try_into()
                .unwrap();
        // Non-canonical Ed25519 encoding (y == p = 2^255 - 19).
        let non_canonical: [u8; 32] =
            decode_hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
                .try_into()
                .unwrap();

        for bad_bytes in [identity, order2, non_canonical] {
            assert_eq!(
                PasskeyPublicKey::ed25519(bad_bytes),
                Err(CoseKeyError::InvalidPublicKey)
            );
            let bad_cbor = cbor::encode(&CborValue::Map(vec![
                (CborValue::Unsigned(1), CborValue::Unsigned(1)),
                (CborValue::Unsigned(3), CborValue::Negative(-8)),
                (CborValue::Negative(-1), CborValue::Unsigned(6)),
                (
                    CborValue::Negative(-2),
                    CborValue::Bytes(bad_bytes.to_vec()),
                ),
            ]))
            .expect("valid CBOR map");
            assert_eq!(
                parse_cose_key(&bad_cbor),
                Err(CoseKeyError::InvalidPublicKey)
            );
        }
    }

    #[test]
    fn unsupported_key_types_algorithms_curves_and_mismatches_are_rejected() {
        let (x, y) = sample_es256_signing_key().public_key().coordinates();
        let ed_x = sample_ed25519_signing_key().public_key().as_bytes();

        // RSA (kty = 3, alg = -257 RS256).
        let rsa_map = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(3)),
            (CborValue::Unsigned(3), CborValue::Negative(-257)),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&rsa_map),
            Err(CoseKeyError::InvalidKeyType)
        );

        // EC2 with RS256 (alg = -257).
        let ec2_rs256 = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(2)),
            (CborValue::Unsigned(3), CborValue::Negative(-257)),
            (CborValue::Negative(-1), CborValue::Unsigned(1)),
            (CborValue::Negative(-2), CborValue::Bytes(x.to_vec())),
            (CborValue::Negative(-3), CborValue::Bytes(y.to_vec())),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&ec2_rs256),
            Err(CoseKeyError::UnsupportedAlgorithm)
        );

        // Mismatched kty = EC2 (2) with alg = EdDSA (-8).
        let ec2_eddsa = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(2)),
            (CborValue::Unsigned(3), CborValue::Negative(-8)),
            (CborValue::Negative(-1), CborValue::Unsigned(6)),
            (CborValue::Negative(-2), CborValue::Bytes(ed_x.to_vec())),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&ec2_eddsa),
            Err(CoseKeyError::UnsupportedAlgorithm)
        );

        // Mismatched kty = OKP (1) with alg = ES256 (-7).
        let okp_es256 = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(1)),
            (CborValue::Unsigned(3), CborValue::Negative(-7)),
            (CborValue::Negative(-1), CborValue::Unsigned(1)),
            (CborValue::Negative(-2), CborValue::Bytes(x.to_vec())),
            (CborValue::Negative(-3), CborValue::Bytes(y.to_vec())),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&okp_es256),
            Err(CoseKeyError::UnsupportedAlgorithm)
        );

        // P-384 curve (crv = 2) with ES256.
        let p384 = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(2)),
            (CborValue::Unsigned(3), CborValue::Negative(-7)),
            (CborValue::Negative(-1), CborValue::Unsigned(2)),
            (CborValue::Negative(-2), CborValue::Bytes(x.to_vec())),
            (CborValue::Negative(-3), CborValue::Bytes(y.to_vec())),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&p384),
            Err(CoseKeyError::UnsupportedCurve)
        );

        // Ed448 curve (crv = 7) with EdDSA.
        let ed448 = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(1)),
            (CborValue::Unsigned(3), CborValue::Negative(-8)),
            (CborValue::Negative(-1), CborValue::Unsigned(7)),
            (CborValue::Negative(-2), CborValue::Bytes(ed_x.to_vec())),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&ed448),
            Err(CoseKeyError::UnsupportedCurve)
        );
    }

    #[test]
    fn missing_fields_invalid_coordinates_private_key_and_duplicate_keys_are_rejected() {
        let (x, y) = sample_es256_signing_key().public_key().coordinates();
        let ed_x = sample_ed25519_signing_key().public_key().as_bytes();

        // Not a map.
        assert_eq!(
            PasskeyPublicKey::from_cbor(&CborValue::Array(vec![])),
            Err(CoseKeyError::NotAMap)
        );

        // Missing y coordinate on ES256.
        let missing_y = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(2)),
            (CborValue::Unsigned(3), CborValue::Negative(-7)),
            (CborValue::Negative(-1), CborValue::Unsigned(1)),
            (CborValue::Negative(-2), CborValue::Bytes(x.to_vec())),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&missing_y),
            Err(CoseKeyError::MissingField)
        );

        // Missing x coordinate on Ed25519.
        let missing_x = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(1)),
            (CborValue::Unsigned(3), CborValue::Negative(-8)),
            (CborValue::Negative(-1), CborValue::Unsigned(6)),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&missing_x),
            Err(CoseKeyError::MissingField)
        );

        // Compressed boolean y on ES256 is refused.
        let compressed_y = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(2)),
            (CborValue::Unsigned(3), CborValue::Negative(-7)),
            (CborValue::Negative(-1), CborValue::Unsigned(1)),
            (CborValue::Negative(-2), CborValue::Bytes(x.to_vec())),
            (CborValue::Negative(-3), CborValue::Bool(true)),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&compressed_y),
            Err(CoseKeyError::InvalidCoordinate)
        );

        // Short coordinate (31 bytes) is refused.
        let short_x = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(1)),
            (CborValue::Unsigned(3), CborValue::Negative(-8)),
            (CborValue::Negative(-1), CborValue::Unsigned(6)),
            (
                CborValue::Negative(-2),
                CborValue::Bytes(ed_x[..31].to_vec()),
            ),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&short_x),
            Err(CoseKeyError::InvalidCoordinate)
        );

        // Unexpected y parameter on OKP key is refused.
        let okp_with_y = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(1)),
            (CborValue::Unsigned(3), CborValue::Negative(-8)),
            (CborValue::Negative(-1), CborValue::Unsigned(6)),
            (CborValue::Negative(-2), CborValue::Bytes(ed_x.to_vec())),
            (CborValue::Negative(-3), CborValue::Bytes(y.to_vec())),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&okp_with_y),
            Err(CoseKeyError::InvalidCoordinate)
        );

        // Private parameter d (-4) is refused in a public COSE_Key.
        let with_private_d = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(1)),
            (CborValue::Unsigned(3), CborValue::Negative(-8)),
            (CborValue::Negative(-1), CborValue::Unsigned(6)),
            (CborValue::Negative(-2), CborValue::Bytes(ed_x.to_vec())),
            (CborValue::Negative(-4), CborValue::Bytes(vec![0xaa; 32])),
        ]);
        assert_eq!(
            PasskeyPublicKey::from_cbor(&with_private_d),
            Err(CoseKeyError::InvalidPublicKey)
        );

        // Duplicate CBOR map key (two kty=1 entries) is refused by CBOR layer.
        let dup_key_cbor = [0xa2, 0x01, 0x02, 0x01, 0x01];
        assert_eq!(
            parse_cose_key(&dup_key_cbor),
            Err(CoseKeyError::MalformedCbor(CborError::DuplicateMapKey))
        );
    }

    proptest! {
        // Arbitrary bytes never panic the COSE_Key parser.
        #[test]
        fn parse_cose_key_never_panics_on_arbitrary_bytes(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let _ = parse_cose_key(&bytes);
            let _ = parse_cose_key_prefix(&bytes);
        }

        // Every valid Ed25519 seed produces a COSE_Key that round-trips and
        // verifies assertions.
        #[test]
        fn ed25519_keys_round_trip_and_verify(
            seed in proptest::array::uniform32(any::<u8>()),
            message in proptest::collection::vec(any::<u8>(), 0..128),
        ) {
            let signing = Ed25519SigningKey::from_seed(seed);
            let key = PasskeyPublicKey::ed25519(signing.public_key().as_bytes())
                .expect("derived Ed25519 key is valid");
            let encoded = key.encode_cose();
            let parsed = parse_cose_key(&encoded).expect("valid Ed25519 COSE_Key parses");
            prop_assert_eq!(&parsed, &key);
            let sig = signing.sign(&message);
            prop_assert!(parsed.verify_assertion(&message, &sig));
        }

        // Every valid P-256 scalar produces a COSE_Key that round-trips and
        // verifies DER assertions.
        #[test]
        fn es256_keys_round_trip_and_verify(
            scalar in proptest::array::uniform32(any::<u8>()),
            message in proptest::collection::vec(any::<u8>(), 0..128),
        ) {
            if let Ok(signing) = Es256SigningKey::from_scalar(scalar) {
                let (x, y) = signing.public_key().coordinates();
                let key = PasskeyPublicKey::es256(x, y).expect("derived P-256 key is valid");
                let encoded = key.encode_cose();
                let parsed = parse_cose_key(&encoded).expect("valid ES256 COSE_Key parses");
                prop_assert_eq!(&parsed, &key);
                let sig = signing.sign_der(&message);
                prop_assert!(parsed.verify_assertion(&message, &sig));
            }
        }
    }
}
