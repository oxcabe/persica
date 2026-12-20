//! Ed25519 signing and strict verification (RFC 8032 and RFC 9864).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, Error as Pkcs8Error};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize as _;

use crate::{CryptoError, PemDocument};

/// The length of an Ed25519 seed and public key, in bytes.
pub const ED25519_KEY_LENGTH: usize = 32;

/// The length of an Ed25519 signature, in bytes.
pub const ED25519_SIGNATURE_LENGTH: usize = 64;

/// An Ed25519 private key that signs with RFC 9864 `Ed25519`.
///
/// # Security invariant
///
/// The type implements no [`core::fmt::Display`] and no `Serialize`, and its
/// [`core::fmt::Debug`] renders no key byte. The wrapped key erases its secret
/// seed when dropped. The type is not `Copy`, so every copy is explicit and
/// zeroized on drop.
#[derive(Clone)]
pub struct Ed25519SigningKey(SigningKey);

impl Ed25519SigningKey {
    /// Imports a PKCS#8 Ed25519 private key from a PEM document.
    ///
    /// # Security invariant
    ///
    /// This method reads no file and reaches no entropy source. Documents
    /// carrying another algorithm are refused with [`CryptoError::NotEd25519Key`],
    /// and malformed documents are refused with [`CryptoError::Pkcs8`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::NotEd25519Key`] when the document holds a key
    /// other than Ed25519, and [`CryptoError::Pkcs8`] when the document is
    /// malformed.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, CryptoError> {
        SigningKey::from_pkcs8_pem(pem)
            .map(Self)
            .map_err(map_pkcs8_error)
    }

    /// Imports a PKCS#8 Ed25519 private key from a DER document.
    ///
    /// # Security invariant
    ///
    /// Accepts only unencrypted PKCS#8 DER documents holding an Ed25519 key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::NotEd25519Key`] when the document holds a key
    /// other than Ed25519, and [`CryptoError::Pkcs8`] when the document is
    /// malformed.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, CryptoError> {
        SigningKey::from_pkcs8_der(der)
            .map(Self)
            .map_err(map_pkcs8_error)
    }

    /// Imports an Ed25519 private key from a 32-byte RFC 8032 seed.
    ///
    /// # Security invariant
    ///
    /// Every 32-byte value is a valid RFC 8032 section 5.1.5 seed. This method
    /// erases its stack copy of `seed` before returning. The caller owns the
    /// entropy source that produced the seed.
    #[must_use]
    pub fn from_seed(mut seed: [u8; ED25519_KEY_LENGTH]) -> Self {
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self(key)
    }

    /// Exports the key as an unencrypted PKCS#8 PEM document.
    ///
    /// # Security invariant
    ///
    /// The returned [`PemDocument`] erases its buffer on drop and writes no
    /// file. Callers must not log or include the PEM document in responses.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Encode`] when PKCS#8 encoding fails.
    pub fn to_pkcs8_pem(&self) -> Result<PemDocument, CryptoError> {
        self.0
            .to_pkcs8_pem(LineEnding::LF)
            .map(PemDocument::from_zeroizing)
            .map_err(|_| CryptoError::Encode)
    }

    /// Returns the public key corresponding to this private key.
    ///
    /// # Security invariant
    ///
    /// The returned value holds public curve bytes only and no private seed.
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey(self.0.verifying_key())
    }

    /// Signs a message deterministically per RFC 8032 section 5.1.6.
    ///
    /// # Security invariant
    ///
    /// Signing uses deterministic RFC 8032 nonce derivation and reaches no
    /// entropy source. The output is always sixty-four bytes (`R || S`).
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; ED25519_SIGNATURE_LENGTH] {
        let signature: Signature = self.0.sign(message);
        signature.to_bytes()
    }
}

impl core::fmt::Debug for Ed25519SigningKey {
    /// Writes a constant placeholder so debug output carries no key material.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("Ed25519SigningKey(<redacted>)")
    }
}

/// An Ed25519 public key that performs strict signature verification.
///
/// # Security invariant
///
/// Construction rejects non-canonical point encodings and small-order (weak)
/// public keys, so torsion and invalid curve points are unrepresentable.
/// Verification enforces strict RFC 8032 checks rejecting malleable signatures
/// (`S >= L`) and non-canonical `R` encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ed25519PublicKey(VerifyingKey);

impl Ed25519PublicKey {
    /// Imports an Ed25519 public key from thirty-two compressed Edwards bytes.
    ///
    /// # Security invariant
    ///
    /// Rejects invalid curve encodings and small-order keys (`is_weak()`),
    /// ensuring every accepted public key lies outside the small-order torsion
    /// subgroup.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidEd25519PublicKey`] when `bytes` does not
    /// decode to a valid non-weak Ed25519 point.
    pub fn from_bytes(bytes: &[u8; ED25519_KEY_LENGTH]) -> Result<Self, CryptoError> {
        // Reject non-canonical encodings where y >= p = 2^255 - 19 (RFC 8032
        // section 5.1.3 and Project Wycheproof NonCanonicalPoint).
        let is_non_canonical = (bytes[31] & 0x7f) == 0x7f
            && bytes[1..31].iter().all(|&byte| byte == 0xff)
            && bytes[0] >= 0xed;
        if is_non_canonical {
            return Err(CryptoError::InvalidEd25519PublicKey);
        }
        let key =
            VerifyingKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidEd25519PublicKey)?;
        if key.is_weak() {
            return Err(CryptoError::InvalidEd25519PublicKey);
        }
        Ok(Self(key))
    }

    /// Returns the thirty-two compressed public key bytes.
    ///
    /// # Security invariant
    ///
    /// Returns public material only in canonical RFC 8032 encoding.
    #[must_use]
    pub fn as_bytes(&self) -> [u8; ED25519_KEY_LENGTH] {
        self.0.to_bytes()
    }

    /// Returns the RFC 7638 and RFC 8037 SHA-256 JWK thumbprint as unpadded
    /// base64url.
    ///
    /// # Security invariant
    ///
    /// Hashes only the required `OKP` members `crv`, `kty`, and `x` in exact
    /// lexicographic order with zero whitespace and no optional members.
    #[must_use]
    pub fn thumbprint(&self) -> String {
        let members = format!(
            "{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{}\"}}",
            URL_SAFE_NO_PAD.encode(self.as_bytes())
        );
        URL_SAFE_NO_PAD.encode(Sha256::digest(members.as_bytes()))
    }

    /// Strictly verifies an Ed25519 signature over `message`.
    ///
    /// # Security invariant
    ///
    /// Uses strict cofactorless verification (`verify_strict`), rejecting
    /// non-canonical `R` points, `S >= L` malleable signatures, and small-order
    /// components per RFC 8032 errata and Project Wycheproof guidance.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8; ED25519_SIGNATURE_LENGTH]) -> bool {
        let sig = Signature::from_bytes(signature);
        self.0.verify_strict(message, &sig).is_ok()
    }
}

/// Maps a PKCS#8 failure without retaining the document or the key.
///
/// A document whose algorithm or parameters do not match Ed25519 names that
/// mismatch. Every other failure is a malformed document.
fn map_pkcs8_error(error: Pkcs8Error) -> CryptoError {
    match error {
        Pkcs8Error::PublicKey(_) | Pkcs8Error::ParametersMalformed => CryptoError::NotEd25519Key,
        _ => CryptoError::Pkcs8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Es256SigningKey;

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert!(hex.len().is_multiple_of(2));
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
            .collect()
    }

    #[test]
    fn rfc_8032_test_vector_1_empty_message() {
        let seed: [u8; 32] =
            decode_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let expected_pub: [u8; 32] =
            decode_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .try_into()
                .unwrap();
        let expected_sig: [u8; 64] = decode_hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .try_into()
        .unwrap();

        let key = Ed25519SigningKey::from_seed(seed);
        let public = key.public_key();
        assert_eq!(public.as_bytes(), expected_pub);
        let signature = key.sign(b"");
        assert_eq!(signature, expected_sig);
        assert!(public.verify(b"", &signature));
        assert!(!public.verify(b"x", &signature));
    }

    #[test]
    fn pkcs8_pem_round_trips_and_rejects_p256_keys() {
        let key = Ed25519SigningKey::from_seed([7u8; 32]);
        let pem = key.to_pkcs8_pem().expect("ed25519 PEM encodes");
        let parsed = Ed25519SigningKey::from_pkcs8_pem(pem.as_str()).expect("ed25519 PEM parses");
        assert_eq!(parsed.public_key(), key.public_key());
        assert_eq!(format!("{key:?}"), "Ed25519SigningKey(<redacted>)");

        let p256_pem = Es256SigningKey::from_scalar([3u8; 32])
            .unwrap()
            .to_pkcs8_pem()
            .unwrap();
        assert_eq!(
            Ed25519SigningKey::from_pkcs8_pem(p256_pem.as_str()).unwrap_err(),
            CryptoError::NotEd25519Key
        );
    }

    #[test]
    fn malformed_pkcs8_documents_return_pkcs8_error() {
        assert_eq!(
            Ed25519SigningKey::from_pkcs8_pem("not a PKCS#8 document").unwrap_err(),
            CryptoError::Pkcs8
        );
        assert_eq!(
            Ed25519SigningKey::from_pkcs8_pem(
                "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n"
            )
            .unwrap_err(),
            CryptoError::Pkcs8
        );
        assert_eq!(
            Ed25519SigningKey::from_pkcs8_pem(
                "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n"
            )
            .unwrap_err(),
            CryptoError::Pkcs8
        );
        assert_eq!(
            Ed25519SigningKey::from_pkcs8_der(&[0x30, 0x00]).unwrap_err(),
            CryptoError::Pkcs8
        );
        assert_eq!(
            Ed25519SigningKey::from_pkcs8_der(&[]).unwrap_err(),
            CryptoError::Pkcs8
        );

        // A PKCS#8 DER envelope with the Ed25519 OID (1.3.101.112) and a
        // truncated inner private-key OCTET STRING triggers KeyMalformed, which
        // must map to CryptoError::Pkcs8 rather than CryptoError::NotEd25519Key.
        let malformed_ed25519_key_der: &[u8] = &[
            0x30, 0x10, // SEQUENCE (16 bytes)
            0x02, 0x01, 0x00, // INTEGER 0 (version v1)
            0x30, 0x05, // AlgorithmIdentifier SEQUENCE
            0x06, 0x03, 0x2b, 0x65, 0x70, // OID 1.3.101.112 (id-Ed25519)
            0x04, 0x04, // privateKey OCTET STRING (4 bytes)
            0x04, 0x02, 0x01, 0x02, // truncated inner OCTET STRING (2 bytes, not 32)
        ];
        assert_eq!(
            Ed25519SigningKey::from_pkcs8_der(malformed_ed25519_key_der).unwrap_err(),
            CryptoError::Pkcs8
        );
    }

    #[test]
    fn small_order_public_keys_are_rejected_at_construction() {
        // Order 1 (identity point) and order 2 points on Ed25519.
        let identity: [u8; 32] =
            decode_hex("0100000000000000000000000000000000000000000000000000000000000000")
                .try_into()
                .unwrap();
        let order2: [u8; 32] =
            decode_hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
                .try_into()
                .unwrap();
        assert_eq!(
            Ed25519PublicKey::from_bytes(&identity),
            Err(CryptoError::InvalidEd25519PublicKey)
        );
        assert_eq!(
            Ed25519PublicKey::from_bytes(&order2),
            Err(CryptoError::InvalidEd25519PublicKey)
        );
    }

    #[test]
    fn thumbprint_matches_rfc_7638_okp_canonical_json() {
        let key = Ed25519SigningKey::from_seed([9u8; 32]);
        let pub_key = key.public_key();
        let expected_json = format!(
            "{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{}\"}}",
            URL_SAFE_NO_PAD.encode(pub_key.as_bytes())
        );
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(expected_json.as_bytes()));
        assert_eq!(pub_key.thumbprint(), expected);
    }
}
