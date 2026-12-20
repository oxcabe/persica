//! The reason that a cryptographic operation was refused.

use thiserror::Error;

/// The reason that a cryptographic operation was refused.
///
/// # Security invariant
///
/// Every variant is a unit variant, so the value carries no key byte, no
/// scalar, and no fragment of the refused input. A caller can render the value
/// into a log line, a diagnostic span, or a response without disclosing key
/// material.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// The value is not a well-formed PKCS#8 private key document.
    ///
    /// The PEM label, the encoding, or the structure is wrong.
    #[error("the value is not a valid PKCS#8 private key")]
    Pkcs8,
    /// The document holds a key other than a P-256 private key.
    ///
    /// The algorithm identifier or the curve parameter does not match P-256.
    /// This variant covers an RSA key, an Ed25519 key, and an elliptic-curve
    /// key on a different curve.
    #[error("the key is not a P-256 private key")]
    NotP256Key,
    /// The document holds a key other than an Ed25519 private key.
    ///
    /// The algorithm identifier does not match Ed25519. This variant covers an
    /// RSA key, a P-256 key, and any other algorithm.
    #[error("the key is not an Ed25519 private key")]
    NotEd25519Key,
    /// The document holds a key other than a P-384 private key.
    ///
    /// The algorithm identifier or the curve parameter does not match P-384.
    /// This variant covers an RSA key, a P-256 key, an Ed25519 key, an ML-DSA
    /// key, and an elliptic-curve key on a different curve.
    #[error("the key is not a P-384 private key")]
    NotP384Key,
    /// The document holds a key other than an ML-DSA private key.
    ///
    /// The algorithm identifier does not match ML-DSA-44, ML-DSA-65, or
    /// ML-DSA-87, or carries unexpected algorithm parameters.
    #[error("the key is not an ML-DSA private key")]
    NotMlDsaKey,
    /// The scalar is zero, or it is not less than the group order.
    #[error("the scalar is not in the range from one to the group order minus one")]
    ScalarOutOfRange,
    /// The value is not an uncompressed SEC1 point on the expected curve.
    #[error("the value is not an uncompressed elliptic-curve point")]
    InvalidPoint,
    /// The value is not a valid non-weak Ed25519 public key.
    #[error("the value is not a valid non-weak Ed25519 public key")]
    InvalidEd25519PublicKey,
    /// The value is not a valid ML-DSA public key for the declared parameter
    /// set.
    #[error("the value is not a valid ML-DSA public key")]
    InvalidMlDsaPublicKey,
    /// The private key cannot be encoded as a PKCS#8 document.
    #[error("the private key cannot be encoded as PKCS#8")]
    Encode,
    /// The salt is shorter than the floor that a password verifier accepts.
    ///
    /// RFC 9106 section 4 recommends a salt of 128 bits, and this crate
    /// refuses to mint a verifier below that length.
    #[error("the salt is shorter than sixteen bytes")]
    SaltTooShort,
    /// The password verifier cannot be produced.
    ///
    /// The password exceeds [`crate::MAX_PASSWORD_BYTES`], or the library
    /// cannot hash the password or encode the verifier.
    #[error("the password verifier cannot be produced")]
    PasswordHash,
}
