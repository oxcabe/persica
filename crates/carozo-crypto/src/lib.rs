//! Pure key material, signing, verification, hashing, and password hashing.
//! This is the only crate inside the pure protocol core boundary that names a
//! cryptographic library.
//!
//! # Purity invariant
//!
//! This crate performs no input and no output. It reaches no clock, no file
//! system, no socket, and no entropy source, and it carries no runtime. Key
//! material arrives as a value from the caller, so the choice of storage
//! belongs to the adapter.
//!
//! The crate enables `clippy::disallowed_methods` with the list in
//! `clippy.toml`, so a call that reaches ambient authority fails the build.
//!
//! # Public Surface
//!
//! [`Es256SigningKey`] imports a private key, signs a byte string, and exports
//! the key as a zeroizing [`PemDocument`]. [`Es256PublicKey`] verifies a
//! signature and computes the RFC 7638 thumbprint. [`sha256`] returns the
//! digest that the PKCE S256 derivation and the hashing at rest use.
//! [`hash_password`] mints an Argon2id verifier, and [`verify_password`]
//! returns a [`PasswordVerdict`] for one. [`RsaVerifyingKey`] provides
//! verify-only `RS256` and `PS256` signature verification for external keys.
//! [`CryptoError`] and [`RsaKeyError`] name why this crate refuses an
//! operation, and neither type renders key material.
//!
//! No type from the underlying cryptographic library appears in the public
//! surface, so a caller uses this crate without knowing which library
//! implements it.
//!
//! # Worked Example
//!
//! ```
//! use carozo_crypto::Es256SigningKey;
//!
//! # fn main() -> Result<(), carozo_crypto::CryptoError> {
//! let key = Es256SigningKey::from_scalar([1_u8; 32])?;
//! let public = key.public_key();
//! let signature = key.sign(b"the signing input");
//! assert!(public.verify(b"the signing input", &signature));
//! # Ok(())
//! # }
//! ```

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
