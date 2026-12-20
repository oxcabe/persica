//! ES384 signing and verification over the NIST P-384 curve.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::signature::{Signer as _, Verifier as _};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use p384::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, Error as Pkcs8Error, LineEnding};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize as _;

use crate::{CryptoError, PemDocument};

/// The length of an ES384 signature, in bytes.
///
/// The value is two forty-eight-byte integers concatenated (`r || s`), which
/// RFC 7518 section 3.4 defines as the JWS Signature value.
pub const ES384_SIGNATURE_LENGTH: usize = 96;

/// The length of one P-384 coordinate, in bytes.
///
/// RFC 7518 section 6.2.1.2 and section 6.2.1.3 require the full 48-byte field
/// width so a coordinate is never shortened.
pub const ES384_COORDINATE_LENGTH: usize = 48;

/// The length of an uncompressed SEC1 P-384 point, in bytes.
///
/// The value is the `0x04` prefix followed by the two 48-byte coordinates.
pub const ES384_SEC1_UNCOMPRESSED_LENGTH: usize = 97;

/// A P-384 private key that signs with ES384.
///
/// # Security invariant
///
/// The type implements no [`core::fmt::Display`] and no `Serialize`, and its
/// [`core::fmt::Debug`] renders no key byte. The wrapped key erases its scalar
/// when dropped. The type is not `Copy`, so every copy of the scalar is
/// explicit and erased on drop.
#[derive(Clone)]
pub struct Es384SigningKey(SigningKey);

impl Es384SigningKey {
    /// Imports a PKCS#8 P-384 private key from a PEM document.
    ///
    /// # Security invariant
    ///
    /// The method reads no file and reaches no entropy source. Documents
    /// carrying another algorithm or curve are refused with
    /// [`CryptoError::NotP384Key`], and malformed documents are refused with
    /// [`CryptoError::Pkcs8`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::NotP384Key`] when the document holds a key other
    /// than a P-384 private key, and [`CryptoError::Pkcs8`] when the document
    /// is malformed.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, CryptoError> {
        SigningKey::from_pkcs8_pem(pem)
            .map(Self)
            .map_err(map_pkcs8_error)
    }

    /// Imports a PKCS#8 P-384 private key from a DER document.
    ///
    /// # Security invariant
    ///
    /// Accepts only unencrypted PKCS#8 DER documents holding a P-384 key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::NotP384Key`] when the document holds a key other
    /// than a P-384 private key, and [`CryptoError::Pkcs8`] when the document
    /// is malformed.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, CryptoError> {
        SigningKey::from_pkcs8_der(der)
            .map(Self)
            .map_err(map_pkcs8_error)
    }

    /// Imports a P-384 private key from a 48-byte big-endian scalar.
    ///
    /// # Security invariant
    ///
    /// The scalar must lie in the range from one to the P-384 group order minus
    /// one. This method refuses zero and any value at or above the group order,
    /// and erases its stack copy of `scalar` before returning.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::ScalarOutOfRange`] when the scalar is zero or is
    /// not less than the group order.
    pub fn from_scalar(mut scalar: [u8; ES384_COORDINATE_LENGTH]) -> Result<Self, CryptoError> {
        let result = SigningKey::from_slice(&scalar)
            .map(Self)
            .map_err(|_| CryptoError::ScalarOutOfRange);
        scalar.zeroize();
        result
    }

    /// Exports the key as an unencrypted PKCS#8 PEM document.
    ///
    /// # Security invariant
    ///
    /// The returned [`PemDocument`] holds the private scalar in plaintext and
    /// erases its heap buffer on drop. Callers must not log this document or
    /// include it in a response.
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
    /// The returned value carries only the public curve point and no private
    /// scalar.
    #[must_use]
    pub fn public_key(&self) -> Es384PublicKey {
        Es384PublicKey(*self.0.verifying_key())
    }

    /// Signs a message with ES384 and returns the raw `r || s` form.
    ///
    /// # Security invariant
    ///
    /// The nonce is derived deterministically from the private scalar and the
    /// message under RFC 6979 with SHA-384, reaching no entropy source. The
    /// output is always 96 bytes in the order `r` then `s`.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; ES384_SIGNATURE_LENGTH] {
        let signature: Signature = self.0.sign(message);
        let mut output = [0_u8; ES384_SIGNATURE_LENGTH];
        output.copy_from_slice(signature.to_bytes().as_slice());
        output
    }
}

impl core::fmt::Debug for Es384SigningKey {
    /// Writes a constant placeholder so debug output carries no key material.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("Es384SigningKey(<redacted>)")
    }
}

/// A P-384 public key that verifies ES384 signatures.
///
/// # Security invariant
///
/// Construction accepts only points that lie on the P-384 curve, making
/// off-curve points and the point at infinity unrepresentable. The type carries
/// no private scalar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Es384PublicKey(VerifyingKey);

impl Es384PublicKey {
    /// Imports a public key from a 97-byte uncompressed SEC1 point.
    ///
    /// # Security invariant
    ///
    /// Requires the `0x04` uncompressed prefix and full P-384 curve validation.
    /// Compressed points, the point at infinity, and off-curve coordinates are
    /// refused.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidPoint`] when the prefix is not `0x04` or
    /// the bytes do not represent a valid P-384 point.
    pub fn from_sec1_uncompressed(
        point: &[u8; ES384_SEC1_UNCOMPRESSED_LENGTH],
    ) -> Result<Self, CryptoError> {
        if point[0] != 0x04 {
            return Err(CryptoError::InvalidPoint);
        }
        VerifyingKey::from_sec1_bytes(point.as_slice())
            .map(Self)
            .map_err(|_| CryptoError::InvalidPoint)
    }

    /// Returns the affine `x` and `y` coordinates as fixed 48-byte arrays.
    ///
    /// # Security invariant
    ///
    /// Preserves the exact 48-byte field width required by RFC 7518 section
    /// 6.2.1 so thumbprints and JWK encodings remain canonical.
    #[must_use]
    pub fn coordinates(&self) -> ([u8; ES384_COORDINATE_LENGTH], [u8; ES384_COORDINATE_LENGTH]) {
        let point = self.to_sec1_uncompressed();
        let mut x = [0_u8; ES384_COORDINATE_LENGTH];
        let mut y = [0_u8; ES384_COORDINATE_LENGTH];
        x.copy_from_slice(&point[1..1 + ES384_COORDINATE_LENGTH]);
        y.copy_from_slice(&point[1 + ES384_COORDINATE_LENGTH..]);
        (x, y)
    }

    /// Returns the 97-byte uncompressed SEC1 encoding (`0x04 || x || y`).
    ///
    /// # Security invariant
    ///
    /// Produces the single canonical uncompressed point form for SPKI and JWK
    /// derivation.
    #[must_use]
    pub fn to_sec1_uncompressed(&self) -> [u8; ES384_SEC1_UNCOMPRESSED_LENGTH] {
        let encoded = self.0.to_sec1_point(false);
        let mut output = [0_u8; ES384_SEC1_UNCOMPRESSED_LENGTH];
        output.copy_from_slice(encoded.as_bytes());
        output
    }

    /// Returns the RFC 7638 SHA-256 JWK thumbprint as unpadded base64url.
    ///
    /// # Security invariant
    ///
    /// Hashes only the required `EC` members `crv`, `kty`, `x`, and `y` in
    /// exact lexicographic order with zero whitespace and no optional members.
    #[must_use]
    pub fn thumbprint(&self) -> String {
        let (x, y) = self.coordinates();
        let members = format!(
            "{{\"crv\":\"P-384\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
            URL_SAFE_NO_PAD.encode(x),
            URL_SAFE_NO_PAD.encode(y),
        );
        URL_SAFE_NO_PAD.encode(Sha256::digest(members.as_bytes()))
    }

    /// Verifies an ES384 raw `r || s` signature over `message`.
    ///
    /// # Security invariant
    ///
    /// Accepts only exact 96-byte raw `r || s` signatures (never DER) and
    /// rejects zero `r` or `s`, out-of-range scalars, and invalid signatures.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8; ES384_SIGNATURE_LENGTH]) -> bool {
        let Ok(parsed) = Signature::from_slice(signature) else {
            return false;
        };
        self.0.verify(message, &parsed).is_ok()
    }
}

/// Maps a PKCS#8 failure without retaining the document or key material.
fn map_pkcs8_error(error: Pkcs8Error) -> CryptoError {
    match error {
        Pkcs8Error::PublicKey(_) | Pkcs8Error::ParametersMalformed => CryptoError::NotP384Key,
        _ => CryptoError::Pkcs8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ed25519SigningKey, Es256SigningKey};
    use proptest::prelude::*;

    #[test]
    fn round_trips_pkcs8_pem_and_verifies_deterministic_signature() {
        let mut scalar = [0_u8; ES384_COORDINATE_LENGTH];
        scalar[47] = 7;
        let key = Es384SigningKey::from_scalar(scalar).expect("valid P-384 scalar");
        let pem = key.to_pkcs8_pem().expect("encode P-384 PEM");
        let reloaded = Es384SigningKey::from_pkcs8_pem(pem.as_str()).expect("decode P-384 PEM");

        assert_eq!(key.public_key(), reloaded.public_key());
        assert_eq!(
            key.public_key().thumbprint(),
            reloaded.public_key().thumbprint()
        );
        assert_eq!(key.public_key().thumbprint().len(), 43);

        let message = b"header.payload";
        let sig_a = key.sign(message);
        let sig_b = reloaded.sign(message);
        assert_eq!(sig_a, sig_b, "RFC 6979 ES384 signing must be deterministic");
        assert!(key.public_key().verify(message, &sig_a));

        let mut flipped = sig_a;
        flipped[0] ^= 0x01;
        assert!(!key.public_key().verify(message, &flipped));
        assert!(!key.public_key().verify(b"different.payload", &sig_a));
    }

    #[test]
    fn rejects_non_p384_keys_and_invalid_scalars_or_points() {
        let p256_pem = Es256SigningKey::from_scalar([1_u8; 32])
            .expect("valid P-256")
            .to_pkcs8_pem()
            .expect("P-256 PEM");
        assert_eq!(
            Es384SigningKey::from_pkcs8_pem(p256_pem.as_str()).unwrap_err(),
            CryptoError::NotP384Key
        );

        let ed_pem = Ed25519SigningKey::from_seed([2_u8; 32])
            .to_pkcs8_pem()
            .expect("Ed25519 PEM");
        assert_eq!(
            Es384SigningKey::from_pkcs8_pem(ed_pem.as_str()).unwrap_err(),
            CryptoError::NotP384Key
        );

        assert_eq!(
            Es384SigningKey::from_scalar([0_u8; 48]).unwrap_err(),
            CryptoError::ScalarOutOfRange
        );
        assert_eq!(
            Es384SigningKey::from_scalar([0xff_u8; 48]).unwrap_err(),
            CryptoError::ScalarOutOfRange
        );

        // Wrong prefix (compressed marker 0x02) and off-curve point rejected.
        let mut bad_prefix = [0_u8; ES384_SEC1_UNCOMPRESSED_LENGTH];
        bad_prefix[0] = 0x02;
        assert_eq!(
            Es384PublicKey::from_sec1_uncompressed(&bad_prefix),
            Err(CryptoError::InvalidPoint)
        );
        let mut off_curve = [0_u8; ES384_SEC1_UNCOMPRESSED_LENGTH];
        off_curve[0] = 0x04;
        off_curve[48] = 1;
        off_curve[96] = 1;
        assert_eq!(
            Es384PublicKey::from_sec1_uncompressed(&off_curve),
            Err(CryptoError::InvalidPoint)
        );
    }

    #[test]
    fn rfc6979_appendix_a26_p384_sha384_kat_matches() {
        fn decode_hex_48(hex: &str) -> [u8; 48] {
            assert_eq!(hex.len(), 96);
            let mut out = [0_u8; 48];
            for (slot, chunk) in out.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
                let s = core::str::from_utf8(chunk).unwrap();
                *slot = u8::from_str_radix(s, 16).unwrap();
            }
            out
        }

        // RFC 6979 Appendix A.2.6 (ECDSA, 384 bits / NIST P-384, SHA-384, message = "sample").
        let x = decode_hex_48(
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
        );
        let expected_ux = decode_hex_48(
            "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13",
        );
        let expected_uy = decode_hex_48(
            "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720",
        );
        let expected_r = decode_hex_48(
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
        );
        let expected_s = decode_hex_48(
            "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
        );

        let sk = Es384SigningKey::from_scalar(x).expect("RFC 6979 A.2.6 scalar");
        let pk = sk.public_key();
        assert_eq!(pk.coordinates(), (expected_ux, expected_uy));

        let sig = sk.sign(b"sample");
        assert_eq!(&sig[..48], &expected_r);
        assert_eq!(&sig[48..], &expected_s);
        assert!(pk.verify(b"sample", &sig));
    }

    #[test]
    fn debug_redacts_private_key() {
        let key = Es384SigningKey::from_scalar([3_u8; 48]).expect("valid scalar");
        assert_eq!(format!("{key:?}"), "Es384SigningKey(<redacted>)");
    }

    proptest! {
        #[test]
        fn random_valid_p384_scalar_signs_and_verifies(
            lo in proptest::array::uniform32(any::<u8>()),
            hi in proptest::array::uniform16(any::<u8>()),
            msg in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let mut scalar = [0_u8; ES384_COORDINATE_LENGTH];
            scalar[..16].copy_from_slice(&hi);
            scalar[16..].copy_from_slice(&lo);
            if let Ok(sk) = Es384SigningKey::from_scalar(scalar) {
                let pk = sk.public_key();
                let sec1 = pk.to_sec1_uncompressed();
                prop_assert_eq!(Es384PublicKey::from_sec1_uncompressed(&sec1), Ok(pk));
                let sig = sk.sign(&msg);
                prop_assert!(pk.verify(&msg, &sig));
            }
        }
    }
}
