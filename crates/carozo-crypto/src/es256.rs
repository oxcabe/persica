//! ES256 signing and verification over the P-256 curve.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, Error as Pkcs8Error, LineEnding};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize as _;

use crate::{CryptoError, PemDocument};

/// The length of an ES256 signature, in bytes.
///
/// The value is two thirty-two-byte integers concatenated, which RFC 7518
/// section 3.4 defines as the JWS Signature value.
const SIGNATURE_LENGTH: usize = 64;

/// The length of one P-256 coordinate, in bytes.
///
/// RFC 7518 section 6.2.1.2 and section 6.2.1.3 require the full field width,
/// so a coordinate is never shortened.
const COORDINATE_LENGTH: usize = 32;

/// The length of an uncompressed SEC1 point, in bytes.
///
/// The value is the `0x04` prefix followed by the two thirty-two-byte
/// coordinates.
const SEC1_UNCOMPRESSED_LENGTH: usize = 65;

/// The minimum length of a canonical ASN.1 DER-encoded ECDSA signature, in
/// bytes.
///
/// Each positive integer needs at least three bytes (`0x02 0x01 <byte>`), and
/// the outer `SEQUENCE` header adds two bytes for a total of eight bytes.
const MIN_DER_SIGNATURE_LENGTH: usize = 8;

/// The maximum length of a canonical ASN.1 DER-encoded P-256 ECDSA signature,
/// in bytes.
///
/// Each thirty-two-byte integer needs at most one leading `0x00` sign byte plus
/// two bytes of tag and length, giving thirty-five bytes per integer and
/// seventy bytes of content. Because seventy fits in a single short-form length
/// byte, the outer `SEQUENCE` header adds two bytes for a total of seventy-two
/// bytes.
const MAX_DER_SIGNATURE_LENGTH: usize = 72;

/// The ASN.1 DER tag for a constructed `SEQUENCE`.
const ASN1_SEQUENCE_TAG: u8 = 0x30;

/// The ASN.1 DER tag for a primitive `INTEGER`.
const ASN1_INTEGER_TAG: u8 = 0x02;

/// A P-256 private key that signs with ES256.
///
/// # Security invariant
///
/// The type implements no [`core::fmt::Display`] and no `Serialize`, and its
/// [`core::fmt::Debug`] renders no key byte. The wrapped key erases its scalar
/// when the value is dropped. The type is not `Copy`, so a second copy of the
/// scalar is explicit and every copy is erased on drop.
#[derive(Clone)]
pub struct Es256SigningKey(SigningKey);

impl Es256SigningKey {
    /// Imports a PKCS#8 private key from a PEM document.
    ///
    /// # Security invariant
    ///
    /// The method reads no file and reaches no entropy source, so the caller
    /// controls where the document came from. The document must hold a P-256
    /// key, because another algorithm or another curve is refused rather than
    /// converted.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::NotP256Key`] when the document holds a key that
    /// is not a P-256 private key, and [`CryptoError::Pkcs8`] when the document
    /// is malformed.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, CryptoError> {
        SigningKey::from_pkcs8_pem(pem)
            .map(Self)
            .map_err(map_pkcs8_error)
    }

    /// Imports a PKCS#8 private key from a DER document.
    ///
    /// # Security invariant
    ///
    /// The method accepts only the unencrypted PKCS#8 form, so a caller never
    /// hands a password to this crate and the private scalar is never held in
    /// an encrypted container that a second implementation must open. The
    /// document must hold a P-256 key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::NotP256Key`] when the document holds a key that
    /// is not a P-256 private key, and [`CryptoError::Pkcs8`] when the document
    /// is malformed.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, CryptoError> {
        SigningKey::from_pkcs8_der(der)
            .map(Self)
            .map_err(map_pkcs8_error)
    }

    /// Imports a private key from a big-endian scalar.
    ///
    /// # Security Invariant
    ///
    /// The scalar must lie in the range from one to the group order minus one.
    /// This method refuses zero and any value at or above the group order, so
    /// every accepted scalar is invertible and generates the prime-order
    /// subgroup. This method erases its stack copy of the scalar before
    /// returning. The caller owns the source buffer and the entropy that
    /// produced the scalar.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::ScalarOutOfRange`] when the scalar is zero or is
    /// not less than the group order.
    pub fn from_scalar(mut scalar: [u8; 32]) -> Result<Self, CryptoError> {
        let result = SigningKey::from_slice(&scalar)
            .map(Self)
            .map_err(|_| CryptoError::ScalarOutOfRange);
        scalar.zeroize();
        result
    }

    /// Exports the key as an unencrypted PKCS#8 PEM document.
    ///
    /// # Security Invariant
    ///
    /// The returned [`PemDocument`] holds the private scalar in plaintext and
    /// erases its heap buffer on drop. Callers must write this document only to
    /// a location that only the service account can read. Callers must not log
    /// this document, place it in a diagnostic span, or include it in a
    /// response. This method writes no file.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Encode`] when the library cannot encode the key.
    pub fn to_pkcs8_pem(&self) -> Result<PemDocument, CryptoError> {
        self.0
            .to_pkcs8_pem(LineEnding::LF)
            .map(PemDocument::from_zeroizing)
            .map_err(|_| CryptoError::Encode)
    }

    /// Returns the public key that corresponds to this private key.
    ///
    /// # Security invariant
    ///
    /// The returned value carries only the curve point. It holds no private
    /// scalar and no copy of the key material.
    #[must_use]
    pub fn public_key(&self) -> Es256PublicKey {
        Es256PublicKey(*self.0.verifying_key())
    }

    /// Signs a message with ES256 and returns the raw `r || s` form.
    ///
    /// # Security invariant
    ///
    /// The nonce is derived from the private scalar and the message under
    /// RFC 6979, so the method takes no entropy and repeated calls return
    /// identical bytes. The nonce depends on the message digest, so two
    /// messages that differ share a nonce only if SHA-256 collides. The output is sixty-four
    /// bytes in the order `r` then `s`, which is the JWS form and never a DER
    /// structure.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signature: Signature = self.0.sign(message);
        let mut output = [0_u8; SIGNATURE_LENGTH];
        output.copy_from_slice(signature.to_bytes().as_slice());
        output
    }

    /// Signs a message with ES256 and returns the canonical ASN.1 DER form.
    ///
    /// # Security invariant
    ///
    /// The nonce is derived deterministically from the private scalar and the
    /// message under RFC 6979, so this method reaches no entropy source and
    /// repeated calls return identical bytes. The output is a canonical
    /// `SEQUENCE { INTEGER r, INTEGER s }` structure of at most seventy-two
    /// bytes, which matches the WebAuthn assertion signature format.
    #[must_use]
    pub fn sign_der(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature = self.0.sign(message);
        signature.to_der().as_bytes().to_vec()
    }
}

impl core::fmt::Debug for Es256SigningKey {
    /// Writes a constant, so a debug line never carries key material.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("Es256SigningKey(<redacted>)")
    }
}

/// A P-256 public key that verifies ES256 signatures.
///
/// # Security invariant
///
/// The value is constructed only from a point that lies on the P-256 curve, so
/// a point that is not on the curve is unrepresentable. The type carries no
/// private scalar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Es256PublicKey(VerifyingKey);

impl Es256PublicKey {
    /// Imports a public key from an uncompressed SEC1 point.
    ///
    /// # Security invariant
    ///
    /// The value must be sixty-five bytes with the `0x04` prefix that marks an
    /// uncompressed point, and the point must lie on the P-256 curve. A
    /// compressed point, the point at infinity, and a point off the curve are
    /// refused, so one public key has exactly one accepted encoding.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidPoint`] when the prefix is not `0x04` or
    /// the value is not a valid P-256 point.
    pub fn from_sec1_uncompressed(point: &[u8; 65]) -> Result<Self, CryptoError> {
        if point[0] != 0x04 {
            return Err(CryptoError::InvalidPoint);
        }
        VerifyingKey::from_sec1_bytes(point.as_slice())
            .map(Self)
            .map_err(|_| CryptoError::InvalidPoint)
    }

    /// Returns the affine `x` and `y` coordinates as fixed-width values.
    ///
    /// # Security invariant
    ///
    /// Each coordinate is thirty-two bytes, which is the full field width that
    /// RFC 7518 section 6.2.1.2 and section 6.2.1.3 require. A coordinate is
    /// never shortened, because a shortened value has more than one encoding
    /// and two encodings of one key break a thumbprint and a cache key.
    #[must_use]
    pub fn coordinates(&self) -> ([u8; 32], [u8; 32]) {
        let point = self.to_sec1_uncompressed();
        let mut x = [0_u8; COORDINATE_LENGTH];
        let mut y = [0_u8; COORDINATE_LENGTH];
        x.copy_from_slice(&point[1..1 + COORDINATE_LENGTH]);
        y.copy_from_slice(&point[1 + COORDINATE_LENGTH..]);
        (x, y)
    }

    /// Returns the public key as an uncompressed SEC1 point.
    ///
    /// # Security invariant
    ///
    /// The encoding is always sixty-five bytes with the `0x04` prefix.
    /// Compression is never applied, because RFC 7518 section 6.2.1 does not
    /// support a compressed point for ES256.
    #[must_use]
    pub fn to_sec1_uncompressed(&self) -> [u8; 65] {
        let point = self.0.to_sec1_point(false);
        let mut output = [0_u8; SEC1_UNCOMPRESSED_LENGTH];
        output.copy_from_slice(point.as_bytes());
        output
    }

    /// Returns the RFC 7638 SHA-256 thumbprint as unpadded base64url.
    ///
    /// # Security invariant
    ///
    /// The digest covers only the required members `crv`, `kty`, `x`, and `y`,
    /// in the lexicographic order that RFC 7638 section 3 defines, with no
    /// optional member and no whitespace. Two encodings of the same key
    /// therefore produce one value, and the value never depends on a key
    /// identifier or an attribute. The thumbprint identifies a key and does
    /// not authenticate it.
    #[must_use]
    pub fn thumbprint(&self) -> String {
        let (x, y) = self.coordinates();
        let members = format!(
            "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
            URL_SAFE_NO_PAD.encode(x),
            URL_SAFE_NO_PAD.encode(y)
        );
        URL_SAFE_NO_PAD.encode(Sha256::digest(members.as_bytes()))
    }

    /// Verifies an ES256 signature over a message.
    ///
    /// # Security invariant
    ///
    /// The type fixes the signature at sixty-four bytes. The two components
    /// must be nonzero scalars below the group order; a zero component or an
    /// out-of-range component fails verification rather than raising an error,
    /// so a caller cannot mistake a malformed signature for a satisfied check.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        Signature::from_slice(signature.as_slice())
            .is_ok_and(|signature| self.0.verify(message, &signature).is_ok())
    }

    /// Verifies an ASN.1 DER-encoded ES256 signature over a message.
    ///
    /// # Security invariant
    ///
    /// This method parses the signature with a strict bounded ASN.1 DER
    /// decoder before curve verification. It refuses inputs longer than
    /// seventy-two bytes, indefinite or non-minimal length encodings, trailing
    /// bytes, negative integers, unnecessary leading zero bytes, zero
    /// components, and components at or above the P-256 group order. Both
    /// low-S and high-S canonical DER signatures verify so that hardware
    /// WebAuthn authenticators interoperate reliably.
    #[must_use]
    pub fn verify_der(&self, message: &[u8], der_signature: &[u8]) -> bool {
        let Some(raw) = parse_strict_der_ecdsa(der_signature) else {
            return false;
        };
        self.verify(message, &raw)
    }
}

/// Parses a strictly canonical ASN.1 DER ECDSA signature into fixed-width
/// `r || s` bytes.
///
/// Rejects inputs outside the eight-to-seventy-two-byte range, indefinite or
/// multi-byte lengths, trailing bytes, negative integers, zero integers,
/// unnecessary leading zero bytes, and integers wider than thirty-two bytes.
fn parse_strict_der_ecdsa(der: &[u8]) -> Option<[u8; SIGNATURE_LENGTH]> {
    if der.len() < MIN_DER_SIGNATURE_LENGTH || der.len() > MAX_DER_SIGNATURE_LENGTH {
        return None;
    }
    if der[0] != ASN1_SEQUENCE_TAG {
        return None;
    }
    let content_len_byte = der[1];
    // For P-256, canonical sequence content never exceeds seventy bytes, so
    // the high bit that signals indefinite or multi-byte length is never valid.
    if (content_len_byte & 0x80) != 0 {
        return None;
    }
    let content_len = usize::from(content_len_byte);
    if der.len() != 2 + content_len {
        return None;
    }
    let rest = &der[2..];
    let (r, rest) = parse_strict_der_positive_int32(rest)?;
    let (s, rest) = parse_strict_der_positive_int32(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let mut raw = [0_u8; SIGNATURE_LENGTH];
    raw[..COORDINATE_LENGTH].copy_from_slice(&r);
    raw[COORDINATE_LENGTH..].copy_from_slice(&s);
    Some(raw)
}

/// Parses one strictly canonical positive ASN.1 DER `INTEGER` into a
/// thirty-two-byte big-endian buffer and returns the remaining slice.
fn parse_strict_der_positive_int32(input: &[u8]) -> Option<([u8; COORDINATE_LENGTH], &[u8])> {
    if input.len() < 3 || input[0] != ASN1_INTEGER_TAG {
        return None;
    }
    let len_byte = input[1];
    if len_byte == 0 || (len_byte & 0x80) != 0 {
        return None;
    }
    let len = usize::from(len_byte);
    if len > COORDINATE_LENGTH + 1 || input.len() < 2 + len {
        return None;
    }
    let value = &input[2..2 + len];
    // A set high bit in the first byte encodes a negative two's complement
    // integer, which is never a valid ECDSA component.
    if (value[0] & 0x80) != 0 {
        return None;
    }
    let magnitude = if value[0] == 0x00 {
        // A leading zero byte is canonical only when it prevents a positive
        // integer with a set high bit from reading as negative. This rule also
        // refuses the zero integer (`0x02 0x01 0x00`).
        if value.len() < 2 || (value[1] & 0x80) == 0 {
            return None;
        }
        &value[1..]
    } else {
        if value.len() > COORDINATE_LENGTH {
            return None;
        }
        value
    };
    let mut fixed = [0_u8; COORDINATE_LENGTH];
    fixed[COORDINATE_LENGTH - magnitude.len()..].copy_from_slice(magnitude);
    Some((fixed, &input[2 + len..]))
}

/// Maps a PKCS#8 failure without retaining the document or the key.
///
/// A document whose algorithm or curve is not P-256 names that mismatch. Every
/// other failure is a malformed document.
fn map_pkcs8_error(error: Pkcs8Error) -> CryptoError {
    match error {
        Pkcs8Error::PublicKey(_) | Pkcs8Error::ParametersMalformed => CryptoError::NotP256Key,
        _ => CryptoError::Pkcs8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The private scalar from RFC 6979 Appendix A.2.5.
    const RFC6979_SCALAR: &str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
    /// The `x` coordinate of the public key from RFC 6979 Appendix A.2.5.
    const RFC6979_X: &str = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6";
    /// The `y` coordinate of the public key from RFC 6979 Appendix A.2.5.
    const RFC6979_Y: &str = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
    /// The `r` value that RFC 6979 Appendix A.2.5 publishes for SHA-256 and
    /// the message `sample`.
    const RFC6979_R: &str = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716";
    /// The `s` value that RFC 6979 Appendix A.2.5 publishes for SHA-256 and
    /// the message `sample`.
    const RFC6979_S: &str = "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8";

    /// Deterministic PKCS#8 ES256 test fixture, stored inline so the crate
    /// packages without external repository paths.
    const FIXTURE_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgI079K0GvMtExed+2
ed7sojd/X8KGTsA2FgO838jfxtuhRANCAAQcfV6wsyn7w1UW2wvMyWjJGBj9ZmCy
R2IkkrPh/HTQTo0u5c49+C7Faftt3DwFqC9wSKnnBB38qCFlydwl5XqZ
-----END PRIVATE KEY-----
";
    /// The RFC 7638 thumbprint of the committed fixture.
    ///
    /// This value comes from the SHA-256 digest of the canonical member string,
    /// so replacing the fixture without updating this constant fails the test
    /// suite.
    const FIXTURE_THUMBPRINT: &str = "4jDhvRcwTVeYWd5Pjua_aIgr9yjSalPtQejD_11TkQM";

    /// A valid PKCS#8 Ed25519 private key, used to prove that a non-EC document
    /// is refused by name rather than converted or accepted.
    const ED25519_PKCS8_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJZSiG1u3S0A1ls9end+ihnupzW9PbQlA3Q7MDFnu6cI
-----END PRIVATE KEY-----
";

    /// Decodes a hexadecimal literal into a fixed-size array.
    fn hex<const N: usize>(text: &str) -> [u8; N] {
        assert_eq!(text.len(), N * 2, "the literal holds {N} bytes");
        let mut output = [0_u8; N];
        for (index, byte) in output.iter_mut().enumerate() {
            let start = index * 2;
            *byte = u8::from_str_radix(&text[start..start + 2], 16)
                .expect("the literal is hexadecimal");
        }
        output
    }

    /// Returns the key that RFC 6979 Appendix A.2.5 publishes.
    fn rfc6979_key() -> Es256SigningKey {
        Es256SigningKey::from_scalar(hex(RFC6979_SCALAR))
            .expect("RFC 6979 Appendix A.2.5 supplies a valid scalar")
    }

    /// Returns the committed fixture key.
    fn fixture_key() -> Es256SigningKey {
        Es256SigningKey::from_pkcs8_pem(FIXTURE_PEM).expect("the committed fixture parses")
    }

    // RFC 6979 Appendix A.2.5, ECDSA over NIST P-256:
    //
    //   private key:
    //   x = C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    //
    //   public key:
    //   Ux = 60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
    //   Uy = 7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
    //
    //   With SHA-256, message = "sample":
    //   r = EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
    //   s = F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8
    //
    // The vector pins the nonce derivation and the curve arithmetic together.
    // A random nonce would match only if it equalled the derived value, which
    // is infeasible to arrange.
    #[test]
    fn rfc6979_appendix_a_2_5_matches_the_published_vector() {
        let key = rfc6979_key();
        let signature = key.sign(b"sample");
        let (r, s) = signature.split_at(COORDINATE_LENGTH);
        assert_eq!(r, hex::<COORDINATE_LENGTH>(RFC6979_R).as_slice());
        assert_eq!(s, hex::<COORDINATE_LENGTH>(RFC6979_S).as_slice());

        let public = key.public_key();
        assert_eq!(
            public.coordinates(),
            (hex(RFC6979_X), hex(RFC6979_Y)),
            "the public key matches the vector"
        );
        assert!(public.verify(b"sample", &signature));
    }

    // RFC 7518 section 3.4 defines the JWS Signature value as the
    // concatenation of two thirty-two-byte integers in the order R and S. A
    // DER structure carries a tag, a length, and two integer headers, so it is
    // longer and it starts with the SEQUENCE tag 0x30.
    #[test]
    fn the_signature_is_the_raw_form_and_not_der() {
        let key = rfc6979_key();
        let signature = key.sign(b"sample");
        assert_eq!(signature.len(), SIGNATURE_LENGTH);
        assert_ne!(signature[0], 0x30, "a DER SEQUENCE starts with 0x30");

        let parsed = Signature::from_slice(signature.as_slice()).expect("the raw form parses");
        let der = parsed.to_der();
        assert!(
            der.as_bytes().len() > SIGNATURE_LENGTH,
            "the DER form is longer than the JWS form"
        );
        assert_eq!(der.as_bytes()[0], 0x30, "the DER form starts with 0x30");
    }

    #[test]
    fn pkcs8_pem_round_trip_preserves_the_public_key() {
        let key = rfc6979_key();
        let pem = key.to_pkcs8_pem().expect("the key encodes");
        assert!(pem.as_str().starts_with("-----BEGIN PRIVATE KEY-----"));
        assert!(pem.as_str().contains("-----END PRIVATE KEY-----"));
        assert_eq!(AsRef::<str>::as_ref(&pem), pem.as_str());
        assert_eq!(AsRef::<[u8]>::as_ref(&pem), pem.as_str().as_bytes());
        assert_eq!(format!("{pem:?}"), "PemDocument(<redacted>)");
        let restored = Es256SigningKey::from_pkcs8_pem(pem.as_str()).expect("the document parses");
        assert_eq!(restored.public_key(), key.public_key());
    }

    #[test]
    fn pkcs8_der_import_matches_the_pem_import() {
        let key = rfc6979_key();
        let pem = key.to_pkcs8_pem().expect("the key encodes");
        let inner: p256::ecdsa::SigningKey =
            p256::pkcs8::DecodePrivateKey::from_pkcs8_pem(pem.as_str())
                .expect("the document parses");
        let der = p256::pkcs8::EncodePrivateKey::to_pkcs8_der(&inner).expect("the key encodes");
        let restored =
            Es256SigningKey::from_pkcs8_der(der.as_bytes()).expect("the document parses");
        assert_eq!(restored.public_key(), key.public_key());
    }

    #[test]
    fn a_non_ec_pem_is_refused_by_name() {
        assert_eq!(
            Es256SigningKey::from_pkcs8_pem(ED25519_PKCS8_PEM).unwrap_err(),
            CryptoError::NotP256Key,
            "an Ed25519 key is not converted into a P-256 key"
        );
    }

    #[test]
    fn a_malformed_pem_is_refused() {
        assert_eq!(
            Es256SigningKey::from_pkcs8_pem("not a PKCS#8 document").unwrap_err(),
            CryptoError::Pkcs8
        );
        assert_eq!(
            Es256SigningKey::from_pkcs8_der(&[0x30, 0x00]).unwrap_err(),
            CryptoError::Pkcs8
        );
    }

    #[test]
    fn a_scalar_outside_the_range_is_refused() {
        assert_eq!(
            Es256SigningKey::from_scalar([0_u8; COORDINATE_LENGTH]).unwrap_err(),
            CryptoError::ScalarOutOfRange,
            "zero has no inverse"
        );
        assert_eq!(
            Es256SigningKey::from_scalar([0xff_u8; COORDINATE_LENGTH]).unwrap_err(),
            CryptoError::ScalarOutOfRange,
            "a value above the group order is not a scalar"
        );
    }

    #[test]
    fn coordinates_agree_with_the_uncompressed_point() {
        let public = rfc6979_key().public_key();
        let point = public.to_sec1_uncompressed();
        assert_eq!(point[0], 0x04, "the uncompressed prefix");
        let (x, y) = public.coordinates();
        assert_eq!(x.as_slice(), &point[1..1 + COORDINATE_LENGTH]);
        assert_eq!(y.as_slice(), &point[1 + COORDINATE_LENGTH..]);
        assert_eq!(Es256PublicKey::from_sec1_uncompressed(&point), Ok(public));
    }

    #[test]
    fn an_invalid_point_is_refused() {
        assert_eq!(
            Es256PublicKey::from_sec1_uncompressed(&[0_u8; SEC1_UNCOMPRESSED_LENGTH]),
            Err(CryptoError::InvalidPoint),
            "the point at infinity is not a valid public key"
        );

        let mut compressed = rfc6979_key().public_key().to_sec1_uncompressed();
        compressed[0] = 0x02;
        assert_eq!(
            Es256PublicKey::from_sec1_uncompressed(&compressed),
            Err(CryptoError::InvalidPoint),
            "RFC 7518 section 6.2.1 does not support a compressed point"
        );

        let mut off_curve = rfc6979_key().public_key().to_sec1_uncompressed();
        off_curve[SEC1_UNCOMPRESSED_LENGTH - 1] ^= 0x01;
        assert_eq!(
            Es256PublicKey::from_sec1_uncompressed(&off_curve),
            Err(CryptoError::InvalidPoint),
            "a point that is not on the curve is not a public key"
        );
    }

    // RFC 7638 section 3 defines the hash input as an object that holds only
    // the required members, ordered lexicographically by member name, with no
    // whitespace. For an elliptic curve public key the required members are
    // crv, kty, x, and y. The coordinate values below are the unpadded
    // base64url forms of the coordinates in RFC 6979 Appendix A.2.5. The
    // expected value is computed from this literal, so the test does not
    // depend on how the implementation assembles the member string.
    #[test]
    fn the_thumbprint_hashes_the_canonical_members() {
        let members = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y\",\"y\":\"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk\"}";
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(members.as_bytes()));
        let thumbprint = rfc6979_key().public_key().thumbprint();
        assert_eq!(thumbprint, expected);
        assert_eq!(thumbprint, "DOvxvJiAdIqVWIkFt5hDtCunXLF0BV4-JGv4f-ALSm0");
        assert!(!thumbprint.contains('='), "the value is unpadded");
    }

    #[test]
    fn the_committed_fixture_parses_and_keeps_its_thumbprint() {
        let key = fixture_key();
        assert_eq!(key.public_key().thumbprint(), FIXTURE_THUMBPRINT);
        let message = b"the fixture key signs this message";
        let signature = key.sign(message);
        assert!(key.public_key().verify(message, &signature));
    }

    /// The P-256 curve group order `n`, in big-endian bytes.
    const P256_ORDER: &str = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";

    /// Encodes an unsigned big-endian integer as a canonical ASN.1 DER
    /// `INTEGER`.
    fn encode_der_int(bytes: &[u8]) -> Vec<u8> {
        let first_nonzero = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let trimmed = &bytes[first_nonzero..];
        let needs_zero = (trimmed[0] & 0x80) != 0;
        let len = trimmed.len() + usize::from(needs_zero);
        let mut out = Vec::with_capacity(2 + len);
        out.push(ASN1_INTEGER_TAG);
        out.push(u8::try_from(len).expect("P-256 DER integer length fits in u8"));
        if needs_zero {
            out.push(0x00);
        }
        out.extend_from_slice(trimmed);
        out
    }

    /// Wraps two encoded DER `INTEGER` values in a canonical `SEQUENCE`.
    fn wrap_der_sequence(r_encoded: &[u8], s_encoded: &[u8]) -> Vec<u8> {
        let content_len = r_encoded.len() + s_encoded.len();
        let mut out = Vec::with_capacity(2 + content_len);
        out.push(ASN1_SEQUENCE_TAG);
        out.push(u8::try_from(content_len).expect("P-256 DER sequence length fits in u8"));
        out.extend_from_slice(r_encoded);
        out.extend_from_slice(s_encoded);
        out
    }

    /// Computes `n - value` for a thirty-two-byte big-endian scalar less than
    /// the P-256 group order `n`.
    fn subtract_from_p256_order(value: &[u8; COORDINATE_LENGTH]) -> [u8; COORDINATE_LENGTH] {
        let order = hex::<COORDINATE_LENGTH>(P256_ORDER);
        let mut out = [0_u8; COORDINATE_LENGTH];
        let mut borrow: u16 = 0;
        for index in (0..COORDINATE_LENGTH).rev() {
            let lhs = u16::from(order[index]);
            let rhs = u16::from(value[index]) + borrow;
            if lhs >= rhs {
                out[index] = (lhs - rhs) as u8;
                borrow = 0;
            } else {
                out[index] = (lhs + 256 - rhs) as u8;
                borrow = 1;
            }
        }
        assert_eq!(borrow, 0, "the input scalar is below the group order");
        out
    }

    #[test]
    fn der_round_trip_verifies_both_high_s_and_low_s_signatures() {
        let key = rfc6979_key();
        let public = key.public_key();
        let message = b"sample";

        // RFC 6979 Appendix A.2.5 produces s = 0xF7CB..., which is high-S
        // (s > n / 2) and requires leading zero bytes for both r and s.
        let high_s_der = key.sign_der(message);
        assert_eq!(high_s_der.len(), MAX_DER_SIGNATURE_LENGTH);
        assert!(public.verify_der(message, &high_s_der));
        assert!(!public.verify_der(b"tampered", &high_s_der));

        // Construct the low-S counterpart (r, n - s) and verify that canonical
        // low-S DER verifies as well.
        let r = hex::<COORDINATE_LENGTH>(RFC6979_R);
        let high_s = hex::<COORDINATE_LENGTH>(RFC6979_S);
        let low_s = subtract_from_p256_order(&high_s);
        assert!(low_s[0] < 0x80, "the negated scalar is low-S");
        let low_s_der = wrap_der_sequence(&encode_der_int(&r), &encode_der_int(&low_s));
        assert!(public.verify_der(message, &low_s_der));
        assert!(!public.verify_der(b"tampered", &low_s_der));
    }

    #[test]
    fn verify_der_rejects_malformed_and_non_canonical_encodings() {
        let key = rfc6979_key();
        let public = key.public_key();
        let message = b"sample";
        let valid_der = key.sign_der(message);
        let r = hex::<COORDINATE_LENGTH>(RFC6979_R);
        let low_s = subtract_from_p256_order(&hex::<COORDINATE_LENGTH>(RFC6979_S));

        // Empty and truncated inputs.
        assert!(!public.verify_der(message, &[]));
        for len in 1..valid_der.len() {
            assert!(
                !public.verify_der(message, &valid_der[..len]),
                "truncated DER of length {len} must fail"
            );
        }

        // Trailing garbage byte after the SEQUENCE.
        let mut trailing_after = valid_der.clone();
        trailing_after.push(0x00);
        assert!(!public.verify_der(message, &trailing_after));

        // Extra trailing element inside the SEQUENCE.
        let r_enc = encode_der_int(&r);
        let s_enc = encode_der_int(&low_s);
        let mut extra_inside = vec![
            ASN1_SEQUENCE_TAG,
            u8::try_from(r_enc.len() + s_enc.len() + 3).unwrap(),
        ];
        extra_inside.extend_from_slice(&r_enc);
        extra_inside.extend_from_slice(&s_enc);
        extra_inside.extend_from_slice(&[ASN1_INTEGER_TAG, 0x01, 0x01]);
        assert!(!public.verify_der(message, &extra_inside));

        // Wrong outer tag.
        let mut wrong_seq_tag = valid_der.clone();
        wrong_seq_tag[0] = 0x31;
        assert!(!public.verify_der(message, &wrong_seq_tag));

        // Non-minimal long-form SEQUENCE length (0x81 <len>).
        let mut long_seq_len = vec![
            ASN1_SEQUENCE_TAG,
            0x81,
            u8::try_from(r_enc.len() + s_enc.len()).unwrap(),
        ];
        long_seq_len.extend_from_slice(&r_enc);
        long_seq_len.extend_from_slice(&s_enc);
        assert!(!public.verify_der(message, &long_seq_len));

        // Indefinite-length SEQUENCE (0x80 ... 0x00 0x00).
        let mut indefinite_seq = vec![ASN1_SEQUENCE_TAG, 0x80];
        indefinite_seq.extend_from_slice(&r_enc);
        indefinite_seq.extend_from_slice(&s_enc);
        indefinite_seq.extend_from_slice(&[0x00, 0x00]);
        assert!(!public.verify_der(message, &indefinite_seq));

        // Non-minimal long-form INTEGER length (0x02 0x81 <len> ...).
        let mut long_int_len = vec![ASN1_INTEGER_TAG, 0x81, s_enc[1]];
        long_int_len.extend_from_slice(&s_enc[2..]);
        let bad_int_len_der = wrap_der_sequence(&r_enc, &long_int_len);
        assert!(!public.verify_der(message, &bad_int_len_der));

        // Unnecessary leading zero byte on low_s (high bit of low_s is 0).
        let mut overpadded_s = vec![
            ASN1_INTEGER_TAG,
            u8::try_from(low_s.len() + 1).unwrap(),
            0x00,
        ];
        overpadded_s.extend_from_slice(&low_s);
        let bad_pad_der = wrap_der_sequence(&r_enc, &overpadded_s);
        assert!(!public.verify_der(message, &bad_pad_der));

        // Double leading zero byte on r (high bit of r is 1).
        let mut double_zero_r = vec![
            ASN1_INTEGER_TAG,
            u8::try_from(r.len() + 2).unwrap(),
            0x00,
            0x00,
        ];
        double_zero_r.extend_from_slice(&r);
        assert_eq!(
            parse_strict_der_ecdsa(&wrap_der_sequence(&double_zero_r, &s_enc)),
            None
        );

        // Negative integer encoding (omits required leading 0x00 for r >= 2^255).
        let mut negative_r = vec![ASN1_INTEGER_TAG, u8::try_from(r.len()).unwrap()];
        negative_r.extend_from_slice(&r);
        let negative_der = wrap_der_sequence(&negative_r, &s_enc);
        assert!(!public.verify_der(message, &negative_der));

        // Zero component (r = 0) and empty INTEGER (0x02 0x00).
        let zero_int = [ASN1_INTEGER_TAG, 0x01, 0x00];
        let empty_int = [ASN1_INTEGER_TAG, 0x00];
        assert!(!public.verify_der(message, &wrap_der_sequence(&zero_int, &s_enc)));
        assert!(!public.verify_der(message, &wrap_der_sequence(&r_enc, &zero_int)));
        assert!(!public.verify_der(message, &wrap_der_sequence(&empty_int, &s_enc)));

        // Out-of-range component (r == n).
        let order_enc = encode_der_int(&hex::<COORDINATE_LENGTH>(P256_ORDER));
        assert!(!public.verify_der(message, &wrap_der_sequence(&order_enc, &s_enc)));
        assert!(!public.verify_der(message, &wrap_der_sequence(&r_enc, &order_enc)));
    }

    proptest! {
        // Identical input produces identical output, because the nonce is a
        // function of the key and the message, and the signature verifies.
        #[test]
        fn signing_is_deterministic_and_verifies(
            message in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let key = fixture_key();
            let first = key.sign(&message);
            let second = key.sign(&message);
            prop_assert_eq!(first, second);
            prop_assert!(key.public_key().verify(&message, &first));
        }

        // DER signing is deterministic and verifies through the strict DER
        // decoder for every message.
        #[test]
        fn der_signing_is_deterministic_and_verifies(
            message in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let key = fixture_key();
            let first = key.sign_der(&message);
            let second = key.sign_der(&message);
            prop_assert_eq!(&first, &second);
            prop_assert!(first.len() >= MIN_DER_SIGNATURE_LENGTH);
            prop_assert!(first.len() <= MAX_DER_SIGNATURE_LENGTH);
            prop_assert!(key.public_key().verify_der(&message, &first));
        }

        // Arbitrary byte sequences never panic the strict DER verifier.
        #[test]
        fn verify_der_never_panics_on_arbitrary_bytes(
            message in proptest::collection::vec(any::<u8>(), 0..64),
            der in proptest::collection::vec(any::<u8>(), 0..128),
        ) {
            let public = fixture_key().public_key();
            let _ = public.verify_der(&message, &der);
        }

        // One flipped bit in the message fails verification, so a signature
        // covers every bit of the input.
        #[test]
        fn a_flipped_message_bit_fails_verification(
            message in proptest::collection::vec(any::<u8>(), 1..256),
            position in any::<proptest::sample::Index>(),
            bit in 0_u8..8,
        ) {
            let key = fixture_key();
            let signature = key.sign(&message);
            let mut altered = message;
            let index = position.index(altered.len());
            altered[index] ^= 1 << bit;
            prop_assert!(!key.public_key().verify(&altered, &signature));
        }

        // One flipped bit in r or in s fails verification for this message and
        // this key, because the altered value is not the pair that the signer
        // produced.
        //
        // The property is not that a signature is unique. ECDSA accepts both
        // s and n - s, so a second valid signature exists for the same message
        // and key, and a uniqueness claim would be false.
        #[test]
        fn a_flipped_bit_in_r_or_s_fails_verification_for_this_message_and_key(
            position in any::<proptest::sample::Index>(),
            bit in 0_u8..8,
        ) {
            let key = fixture_key();
            let message = b"the signature covers these exact bytes";
            let signature = key.sign(message);
            let mut altered = signature;
            let index = position.index(altered.len());
            altered[index] ^= 1 << bit;
            prop_assert!(!key.public_key().verify(message, &altered));
        }

        // Every scalar that the import accepts survives a PKCS#8 export and
        // import with the same public key, and the restored key signs.
        #[test]
        fn a_scalar_round_trips_through_pkcs8(
            scalar in proptest::array::uniform32(any::<u8>()),
        ) {
            if let Ok(key) = Es256SigningKey::from_scalar(scalar) {
                let pem = key.to_pkcs8_pem().expect("a valid key encodes");
                let restored = Es256SigningKey::from_pkcs8_pem(pem.as_str())
                    .expect("the exported document parses");
                prop_assert_eq!(restored.public_key(), key.public_key());
                let message = b"round trip";
                prop_assert!(restored.public_key().verify(message, &restored.sign(message)));
            }
        }
    }
}
