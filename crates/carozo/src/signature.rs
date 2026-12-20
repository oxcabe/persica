//! The signature value and the bytes that a signature covers.

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo_crypto::{
    ES384_SIGNATURE_LENGTH, ML_DSA_44_SIGNATURE_LENGTH, ML_DSA_65_SIGNATURE_LENGTH,
    ML_DSA_87_SIGNATURE_LENGTH,
};
use thiserror::Error;

use crate::key::Algorithm;

/// The length of an ES256 or Ed25519 raw JWS signature, in bytes.
///
/// For ES256, this value is two 32-byte integers (`r || s`). For Ed25519, it
/// is the 64-byte RFC 8032 signature (`R || S`).
///
/// # Security invariant
///
/// A buffer sized by this constant never truncates or pads a 64-byte classical
/// signature, and [`Signature::from_base64url`] accepts only exact 64-byte
/// values.
pub const SIGNATURE_LENGTH: usize = 64;

/// Closed length-enforced storage for raw JWS signatures across all supported
/// classical and post-quantum algorithms.
///
/// Large ML-DSA signatures (`2,420` to `4,627` bytes) are heap-boxed so
/// [`Signature`] stays compact on the stack while making invalid lengths
/// unrepresentable.
#[derive(Clone, Hash, PartialEq, Eq)]
enum SignatureBytes {
    Fixed64([u8; SIGNATURE_LENGTH]),
    Es384([u8; ES384_SIGNATURE_LENGTH]),
    MlDsa44(Box<[u8; ML_DSA_44_SIGNATURE_LENGTH]>),
    MlDsa65(Box<[u8; ML_DSA_65_SIGNATURE_LENGTH]>),
    MlDsa87(Box<[u8; ML_DSA_87_SIGNATURE_LENGTH]>),
}

/// A JWS signature in canonical raw byte form (`r || s` for ECDSA, `R || S`
/// for Ed25519, or raw FIPS 204 bytes for ML-DSA).
///
/// # Security invariant
///
/// Every variant enforces the exact fixed byte length required by its JWS
/// algorithm (`64`, `96`, `2,420`, `3,309`, or `4,627` bytes), rejecting DER
/// encodings, truncated signatures, and padded signatures at construction time.
///
/// ```
/// # use carozo::Signature;
/// let signature = Signature::from_bytes([7u8; 64]);
/// let encoded = signature.to_base64url();
/// assert_eq!(encoded.len(), 86, "unpadded base64url of 64 bytes");
/// assert_eq!(Signature::from_base64url(&encoded), Ok(signature));
/// ```
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct Signature(SignatureBytes);

impl Signature {
    /// Creates a 64-byte classical JWS signature (`ES256` or `Ed25519`).
    ///
    /// # Security invariant
    ///
    /// The fixed array makes a truncated or padded 64-byte signature
    /// unrepresentable.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SIGNATURE_LENGTH]) -> Signature {
        Signature(SignatureBytes::Fixed64(bytes))
    }

    /// Creates a 96-byte `ES384` (`r || s`) raw JWS signature.
    ///
    /// # Security invariant
    ///
    /// The fixed array enforces the exact 96-byte RFC 7518 `ES384` signature
    /// width.
    #[must_use]
    pub const fn from_es384(bytes: [u8; ES384_SIGNATURE_LENGTH]) -> Signature {
        Signature(SignatureBytes::Es384(bytes))
    }

    /// Creates a signature from raw bytes validated against the exact length of
    /// `algorithm`.
    ///
    /// # Security invariant
    ///
    /// Rejects any slice whose length differs from
    /// [`Algorithm::signature_length`], preventing truncated, padded, or
    /// cross-algorithm signature values from crossing a port boundary.
    ///
    /// # Error Conditions
    ///
    /// Returns [`SignatureError::Length`] when `bytes.len()` does not match
    /// `algorithm.signature_length()`.
    pub fn from_slice_for(algorithm: Algorithm, bytes: &[u8]) -> Result<Signature, SignatureError> {
        if bytes.len() != algorithm.signature_length() {
            return Err(SignatureError::Length);
        }
        match algorithm {
            Algorithm::Es256 | Algorithm::Ed25519 => {
                let arr: [u8; SIGNATURE_LENGTH] =
                    bytes.try_into().map_err(|_| SignatureError::Length)?;
                Ok(Signature(SignatureBytes::Fixed64(arr)))
            }
            Algorithm::Es384 => {
                let arr: [u8; ES384_SIGNATURE_LENGTH] =
                    bytes.try_into().map_err(|_| SignatureError::Length)?;
                Ok(Signature(SignatureBytes::Es384(arr)))
            }
            Algorithm::MlDsa44 => Ok(Signature(SignatureBytes::MlDsa44(box_exact(bytes)?))),
            Algorithm::MlDsa65 => Ok(Signature(SignatureBytes::MlDsa65(box_exact(bytes)?))),
            Algorithm::MlDsa87 => Ok(Signature(SignatureBytes::MlDsa87(box_exact(bytes)?))),
        }
    }

    /// Returns the raw signature bytes.
    ///
    /// # Security invariant
    ///
    /// The returned slice always carries the exact canonical byte width of the
    /// signature variant (`64`, `96`, `2,420`, `3,309`, or `4,627` bytes).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            SignatureBytes::Fixed64(bytes) => bytes.as_slice(),
            SignatureBytes::Es384(bytes) => bytes.as_slice(),
            SignatureBytes::MlDsa44(bytes) => bytes.as_slice(),
            SignatureBytes::MlDsa65(bytes) => bytes.as_slice(),
            SignatureBytes::MlDsa87(bytes) => bytes.as_slice(),
        }
    }

    /// Encodes the signature as unpadded base64url, which is the JSON Web
    /// Signature segment form.
    ///
    /// # Security invariant
    ///
    /// Encodes the raw JWS bytes and never DER, so the produced segment
    /// verifies against peers implementing RFC 7515 and RFC 9964.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.as_bytes())
    }

    /// Decodes a 64-byte classical (`ES256` or `Ed25519`) signature from
    /// unpadded base64url.
    ///
    /// # Security invariant
    ///
    /// Refuses padded base64url and any length other than 64 bytes.
    ///
    /// # Error Conditions
    ///
    /// Returns [`SignatureError::Encoding`] when the value is not unpadded
    /// base64url, and [`SignatureError::Length`] when it does not decode to 64
    /// bytes.
    pub fn from_base64url(value: &str) -> Result<Signature, SignatureError> {
        Self::from_base64url_for(Algorithm::Es256, value)
    }

    /// Decodes a signature for `algorithm` from unpadded base64url.
    ///
    /// # Security invariant
    ///
    /// Refuses padded base64url and any decoded length other than
    /// [`Algorithm::signature_length`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`SignatureError::Encoding`] when `value` is not valid unpadded
    /// base64url, and [`SignatureError::Length`] when the decoded length does
    /// not match `algorithm`.
    pub fn from_base64url_for(
        algorithm: Algorithm,
        value: &str,
    ) -> Result<Signature, SignatureError> {
        let decoded = URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| SignatureError::Encoding)?;
        Self::from_slice_for(algorithm, &decoded)
    }
}

impl fmt::Debug for Signature {
    /// Writes the signature in its base64url form, so a test failure shows the
    /// value that a token carries.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Signature({})", self.to_base64url())
    }
}

/// The reason that a signature was refused.
///
/// # Security invariant
///
/// The variants carry no rejected value, so a message from this type cannot
/// echo attacker-controlled text into a log line or a response.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum SignatureError {
    /// The value is not unpadded base64url.
    #[error("the signature is not unpadded base64url")]
    Encoding,
    /// The decoded byte length does not match the algorithm signature width.
    #[error("the signature length does not match the declared algorithm")]
    Length,
}

/// The byte string that a signature covers.
///
/// A JSON Web Signature signs the encoded header, a period, and the encoded
/// payload, which is the exact received text and never a re-serialization.
/// The value is owned, so a port future borrows only the capability that
/// produces the signature.
///
/// # Security invariant
///
/// The bytes are the exact sequence that the caller assembled, so the signing
/// path cannot re-serialize a header or a payload. Re-serialization is the
/// origin of the key-order, duplicate-key, and encoding-confusion defects that
/// JSON Web Signature implementations accumulate.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct SigningInput(Vec<u8>);

impl SigningInput {
    /// Creates a signing input from owned bytes.
    ///
    /// # Security invariant
    ///
    /// The value is copied or moved into the type and never normalized, so the
    /// bytes that the signer receives are the bytes that the caller produced.
    #[must_use]
    pub fn new(bytes: impl Into<Vec<u8>>) -> SigningInput {
        SigningInput(bytes.into())
    }

    /// Returns the covered bytes.
    ///
    /// # Security invariant
    ///
    /// The borrow lives no longer than the input, so the bytes that a signer
    /// reads are the bytes that the caller assembled for this call and not a
    /// re-serialization of a parsed value.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the covered bytes, consuming the value.
    ///
    /// # Security invariant
    ///
    /// The ownership moves to the caller, so the signing path cannot observe a
    /// second copy that differs from the bytes that the signature covers.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Copies an exact-length byte slice into a heap-boxed fixed array without
/// allocating when `bytes.len() != N`.
fn box_exact<const N: usize>(bytes: &[u8]) -> Result<Box<[u8; N]>, SignatureError> {
    if bytes.len() != N {
        return Err(SignatureError::Length);
    }
    bytes
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .map_err(|_| SignatureError::Length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        // The base64url form round-trips, and it is the unpadded form of exactly
        // sixty-four bytes.
        #[test]
        fn base64url_round_trips(bytes in proptest::array::uniform32(any::<u8>())) {
            let mut joined = [0u8; SIGNATURE_LENGTH];
            joined[..32].copy_from_slice(&bytes);
            joined[32..].copy_from_slice(&bytes);
            let signature = Signature::from_bytes(joined);
            let encoded = signature.to_base64url();
            prop_assert_eq!(encoded.len(), 86);
            prop_assert!(!encoded.contains('='));
            prop_assert_eq!(Signature::from_base64url(&encoded), Ok(signature));
        }

        // A decoded signature keeps every byte across supported algorithms.
        #[test]
        fn from_bytes_keeps_every_byte(bytes in proptest::array::uniform32(any::<u8>())) {
            let mut joined = [0u8; SIGNATURE_LENGTH];
            joined[..32].copy_from_slice(&bytes);
            joined[32..].copy_from_slice(&bytes);
            let signature = Signature::from_bytes(joined);
            prop_assert_eq!(signature.as_bytes(), joined.as_slice());
        }
    }

    #[test]
    fn round_trips_es384_and_mldsa_signatures() {
        for algorithm in [
            Algorithm::Es384,
            Algorithm::MlDsa44,
            Algorithm::MlDsa65,
            Algorithm::MlDsa87,
        ] {
            let raw = vec![0x5a_u8; algorithm.signature_length()];
            let sig = Signature::from_slice_for(algorithm, &raw).expect("exact length succeeds");
            assert_eq!(sig.as_bytes(), raw.as_slice());
            let encoded = sig.to_base64url();
            assert!(!encoded.contains('='));
            assert_eq!(Signature::from_base64url_for(algorithm, &encoded), Ok(sig));
            assert_eq!(
                Signature::from_slice_for(algorithm, &raw[..raw.len() - 1]),
                Err(SignatureError::Length)
            );
        }
    }

    #[test]
    fn refuses_a_value_that_is_not_base64url() {
        assert_eq!(
            Signature::from_base64url("not base64!"),
            Err(SignatureError::Encoding)
        );
        assert_eq!(
            Signature::from_base64url(&format!("{}==", "A".repeat(86))),
            Err(SignatureError::Encoding),
            "padding is a second encoding of the same value"
        );
    }

    #[test]
    fn refuses_a_value_of_the_wrong_length() {
        let short = URL_SAFE_NO_PAD.encode([0u8; 63]);
        assert_eq!(
            Signature::from_base64url(&short),
            Err(SignatureError::Length)
        );
        let long = URL_SAFE_NO_PAD.encode([0u8; 65]);
        assert_eq!(
            Signature::from_base64url(&long),
            Err(SignatureError::Length)
        );
    }

    #[test]
    fn signing_input_is_owned_and_exact() {
        let input = SigningInput::new(*b"header.payload");
        assert_eq!(input.as_bytes(), b"header.payload");
        assert_eq!(input.clone().into_bytes(), b"header.payload".to_vec());
    }
}
