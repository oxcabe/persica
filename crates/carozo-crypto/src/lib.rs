//! Sign and verify messages, hash passwords, and verify one-time codes in Rust.
//! Your application supplies the keys, time, salts, and any required randomness.
//! The crate performs no I/O and reads no clock or entropy source.
//!
//! # Sign and Verify a Message
//!
//! This example uses a fixed P-256 private key as a test fixture. For an
//! application key, import an unencrypted PKCS#8 document with
//! [`Es256SigningKey::from_pkcs8_pem`] or [`Es256SigningKey::from_pkcs8_der`].
//!
//! ```
//! use carozo_crypto::{CryptoError, Es256SigningKey};
//!
//! fn main() -> Result<(), CryptoError> {
//!     let key = Es256SigningKey::from_scalar([1_u8; 32])?;
//!     let public = key.public_key();
//!     let message = b"example message";
//!     let signature = key.sign(message);
//!
//!     assert!(public.verify(message, &signature));
//!     assert!(!public.verify(b"changed message", &signature));
//!     Ok(())
//! }
//! ```
//!
//! [`Es256PublicKey::verify`] checks the exact bytes with the supplied public
//! key. Your application chooses which keys to trust and validates any token
//! claims separately. Protect the original key buffer even after import.
//! An exported [`PemDocument`] contains plaintext and erases its buffer on drop.
//!
//! # Choose an Operation
//!
//! - Sign with [`Es256SigningKey`], [`Es384SigningKey`], [`Ed25519SigningKey`],
//!   or [`MlDsaSigningKey`]. Supply fresh randomness to [`MlDsaSigningKey::sign_hedged`].
//! - Verify external `RS256` or `PS256` signatures with [`RsaVerifyingKey`].
//!   The crate has no RSA signing API.
//! - Create a verifier with [`hash_password`] and a fresh random salt per
//!   credential. Check it with [`verify_password`] and handle [`PasswordVerdict`].
//! - Verify a time-based one-time password with [`verify_totp_6`]. Record
//!   each accepted time step to prevent reuse.
//!
//! Key imports report [`CryptoError`] or [`RsaKeyError`]. Both types omit
//! the rejected key material.

#![cfg_attr(doctest, doc = include_str!("../README.md"))]
#![forbid(unsafe_code)]

mod digest;
mod ed25519;
mod error;
mod es256;
mod es384;
mod mldsa;
mod password;
mod pem;
mod rsa_verify;
mod totp;

pub use digest::{
    SHA256_LENGTH, SHA384_LENGTH, SHA512_LENGTH, SHAKE256_AT_HASH_LENGTH, hmac_sha256,
    hmac_sha256_chunks, sha256, sha256_chunks, sha384, sha512, shake256_32,
};
pub use ed25519::{
    ED25519_KEY_LENGTH, ED25519_SIGNATURE_LENGTH, Ed25519PublicKey, Ed25519SigningKey,
};
pub use error::CryptoError;
pub use es256::{Es256PublicKey, Es256SigningKey};
pub use es384::{
    ES384_COORDINATE_LENGTH, ES384_SEC1_UNCOMPRESSED_LENGTH, ES384_SIGNATURE_LENGTH,
    Es384PublicKey, Es384SigningKey,
};
pub use mldsa::{
    ML_DSA_44_PUBLIC_KEY_LENGTH, ML_DSA_44_SIGNATURE_LENGTH, ML_DSA_65_PUBLIC_KEY_LENGTH,
    ML_DSA_65_SIGNATURE_LENGTH, ML_DSA_87_PUBLIC_KEY_LENGTH, ML_DSA_87_SIGNATURE_LENGTH,
    ML_DSA_SEED_LENGTH, MlDsaPublicKey, MlDsaSigningKey, MlDsaVariant,
};
pub use password::{
    Argon2Params, MAX_PASSWORD_BYTES, MEMORY_CEILING_KIB, MEMORY_FLOOR_KIB, PARALLELISM_CEILING,
    PARALLELISM_FLOOR, PasswordVerdict, SALT_CEILING, SALT_FLOOR, TAG_CEILING, TAG_FLOOR,
    TIME_CEILING, TIME_FLOOR, dummy_verifier_for, hash_password, hash_password_with_params,
    is_usable_verifier, verify_password,
};
pub use pem::PemDocument;
pub use rsa_verify::{
    RSA_MAX_EXPONENT, RSA_MAX_MODULUS_BITS, RSA_MIN_EXPONENT, RSA_MIN_MODULUS_BITS, RsaKeyError,
    RsaVerifyingKey,
};
pub use totp::{
    TOTP_DIGITS, TOTP_MAX_SECRET_BYTES, TOTP_MAX_SKEW_STEPS, TOTP_MIN_SECRET_BYTES,
    TOTP_PERIOD_SECONDS, TotpAlgorithm, hotp_code, totp_code_6, verify_totp_6,
};
