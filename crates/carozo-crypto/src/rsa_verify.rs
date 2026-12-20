//! Verify-only pure-Rust RSA signature verification for external `RS256` and
//! `PS256` keys (RFC 7518 sections 3.3, 3.5, and 6.3.1, and RFC 8017).
//!
//! This module exposes public verification only. It exposes no RSA key
//! generation, no RSA private key type, no RSA signing API, and no entropy
//! dependency.

use core::fmt;

use rsa::traits::PublicKeyParts as _;
use rsa::{BoxedUint, PublicKey};
use sha2::Sha256;
use thiserror::Error;

/// Minimum accepted RSA modulus width, in bits (RFC 7518 sections 3.3 and 3.5).
pub const RSA_MIN_MODULUS_BITS: usize = 2048;

/// Maximum accepted RSA modulus width, in bits.
///
/// Bounding the modulus at 4096 bits caps attacker-controlled modular
/// exponentiation work on untrusted external JSON Web Key Sets.
pub const RSA_MAX_MODULUS_BITS: usize = 4096;

/// Minimum accepted RSA public exponent (`65537`).
///
/// Rejects weak low exponents such as `3` and `17`.
pub const RSA_MIN_EXPONENT: u64 = 65_537;

/// Maximum accepted RSA public exponent (`2^33 - 1`).
///
/// Bounding the exponent prevents denial-of-service verification stalls from
/// oversized public exponents.
pub const RSA_MAX_EXPONENT: u64 = PublicKey::MAX_PUB_EXPONENT;

/// Maximum accepted byte length of an unsigned big-endian exponent slice.
const MAX_EXPONENT_BYTES: usize = 8;

/// Reason that an RSA public key component pair was refused.
///
/// # Security Invariant
///
/// Every variant is a unit variant that carries zero key bytes, so callers can
/// log or propagate this error without disclosing untrusted key material.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RsaKeyError {
    /// The modulus or exponent byte slice is empty.
    #[error("the RSA modulus or public exponent is empty")]
    EmptyComponent,
    /// The modulus or exponent carries a non-minimal leading zero byte.
    #[error("the RSA modulus or public exponent carries a leading zero byte")]
    LeadingZero,
    /// The modulus bit width falls outside the accepted 2048 to 4096 bit range.
    #[error("the RSA modulus bit length must be between 2048 and 4096 bits")]
    ModulusOutOfRange,
    /// The modulus is even and cannot be a valid RSA modulus.
    #[error("the RSA modulus must be odd")]
    EvenModulus,
    /// The exponent exceeds eight bytes, is below 65537, or exceeds the upper
    /// verification bound.
    #[error("the RSA public exponent is outside the accepted range")]
    ExponentOutOfRange,
    /// The public exponent is even and cannot be a valid RSA exponent.
    #[error("the RSA public exponent must be odd")]
    EvenExponent,
    /// The RSA public key failed underlying structural validation.
    #[error("the RSA public key components are invalid")]
    InvalidKey,
}

/// Validated verify-only RSA public key for external `RS256` and `PS256`
/// signature verification.
///
/// # Security Invariant
///
/// Construction enforces RFC 7518 section 6.3.1 minimal big-endian integer
/// representation (no leading zero bytes), a modulus width in `2048..=4096`
/// bits, an odd modulus, and an odd public exponent in
/// `65_537..=RSA_MAX_EXPONENT`. This type carries public parameters only and
/// provides no signing, decryption, key-generation, or entropy-consuming
/// operations.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RsaVerifyingKey {
    inner: PublicKey,
    modulus_bits: usize,
}

impl RsaVerifyingKey {
    /// Constructs a validated verify-only RSA public key from unsigned
    /// big-endian minimal modulus `n` and public exponent `e` byte slices.
    ///
    /// # Security Invariant
    ///
    /// Rejects empty slices, leading zero bytes per RFC 7518 section 6.3.1.1,
    /// modulus widths outside `2048..=4096` bits, even moduli, exponents
    /// longer than eight bytes, exponents below `65_537` or above
    /// [`RSA_MAX_EXPONENT`], and even exponents before allocating big-integer
    /// storage.
    ///
    /// # Error Conditions
    ///
    /// Returns [`RsaKeyError`] when `n` or `e` violates any structural or
    /// cryptographic policy bound.
    pub fn from_components_be(n: &[u8], e: &[u8]) -> Result<Self, RsaKeyError> {
        if n.is_empty() || e.is_empty() {
            return Err(RsaKeyError::EmptyComponent);
        }
        if n[0] == 0 || e[0] == 0 {
            return Err(RsaKeyError::LeadingZero);
        }

        let min_n_bytes = RSA_MIN_MODULUS_BITS / 8;
        let max_n_bytes = RSA_MAX_MODULUS_BITS / 8;
        if n.len() < min_n_bytes || n.len() > max_n_bytes {
            return Err(RsaKeyError::ModulusOutOfRange);
        }
        let modulus_bits = (n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize);
        if !(RSA_MIN_MODULUS_BITS..=RSA_MAX_MODULUS_BITS).contains(&modulus_bits) {
            return Err(RsaKeyError::ModulusOutOfRange);
        }
        if (n[n.len() - 1] & 1) == 0 {
            return Err(RsaKeyError::EvenModulus);
        }

        if e.len() > MAX_EXPONENT_BYTES {
            return Err(RsaKeyError::ExponentOutOfRange);
        }
        let mut e_u64: u64 = 0;
        for &byte in e {
            e_u64 = (e_u64 << 8) | u64::from(byte);
        }
        if !(RSA_MIN_EXPONENT..=RSA_MAX_EXPONENT).contains(&e_u64) {
            return Err(RsaKeyError::ExponentOutOfRange);
        }
        if (e_u64 & 1) == 0 {
            return Err(RsaKeyError::EvenExponent);
        }

        let n_bits_precision = u32::try_from(n.len())
            .ok()
            .and_then(|len| len.checked_mul(8))
            .ok_or(RsaKeyError::ModulusOutOfRange)?;
        let n_uint =
            BoxedUint::from_be_slice(n, n_bits_precision).map_err(|_| RsaKeyError::InvalidKey)?;
        let e_uint = BoxedUint::from(e_u64);
        let inner = PublicKey::new_with_size_limits(
            n_uint,
            e_uint,
            RSA_MIN_MODULUS_BITS..=RSA_MAX_MODULUS_BITS,
        )
        .map_err(|_| RsaKeyError::InvalidKey)?;

        debug_assert_eq!(inner.n().bit_width() as usize, modulus_bits);
        Ok(Self {
            inner,
            modulus_bits,
        })
    }

    /// Returns the validated modulus bit width (`2048..=4096`).
    #[must_use]
    pub const fn modulus_bits(&self) -> usize {
        self.modulus_bits
    }

    /// Returns the exact raw signature length in bytes (`ceil(modulus_bits / 8)`).
    #[must_use]
    pub const fn modulus_bytes(&self) -> usize {
        self.modulus_bits.div_ceil(8)
    }

    /// Returns the minimal unsigned big-endian RSA modulus (`n`) bytes with
    /// zero leading zero bytes per RFC 7518 section 6.3.1.1.
    ///
    /// # Security Invariant
    ///
    /// Returns public modulus bytes only; this type holds no private exponent
    /// or prime factors.
    #[must_use]
    pub fn modulus_be(&self) -> Vec<u8> {
        trim_leading_zeros(&self.inner.n().to_be_bytes())
    }

    /// Returns the minimal unsigned big-endian RSA public exponent (`e`) bytes
    /// with zero leading zero bytes per RFC 7518 section 6.3.1.2.
    ///
    /// # Security Invariant
    ///
    /// Returns public exponent bytes only; this type holds no private key
    /// material.
    #[must_use]
    pub fn exponent_be(&self) -> Vec<u8> {
        trim_leading_zeros(&self.inner.e().to_be_bytes())
    }

    /// Verifies an `RS256` (RSASSA-PKCS1-v1_5 with SHA-256) signature over
    /// `message` per RFC 7518 section 3.3 and RFC 8017 section 8.2.
    ///
    /// # Security Invariant
    ///
    /// Rejects signatures whose byte length differs from the modulus octet
    /// length before verification and enforces strict PKCS#1 v1.5 SHA-256
    /// DigestInfo validation.
    #[must_use]
    pub fn verify_rs256(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != self.modulus_bytes() {
            return false;
        }
        self.inner
            .pkcs1v15_verify::<Sha256>(message, signature)
            .is_ok()
    }

    /// Verifies a `PS256` (RSASSA-PSS with SHA-256, MGF1-SHA-256, and a
    /// 32-byte salt) signature over `message` per RFC 7518 section 3.5 and
    /// RFC 8017 section 8.1.
    ///
    /// # Security Invariant
    ///
    /// Rejects signatures whose byte length differs from the modulus octet
    /// length and requires an exact 32-byte salt matching the SHA-256 digest
    /// width.
    #[must_use]
    pub fn verify_ps256(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != self.modulus_bytes() {
            return false;
        }
        self.inner.pss_verify::<Sha256>(message, signature).is_ok()
    }
}

impl fmt::Debug for RsaVerifyingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RsaVerifyingKey")
            .field("modulus_bits", &self.modulus_bits)
            .finish()
    }
}

/// Strips leading zero octets from a non-zero big-endian integer encoding so
/// the output matches RFC 7518 minimal unsigned big-endian representation.
fn trim_leading_zeros(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    bytes[start..].to_vec()
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use rsa::pkcs1::DecodeRsaPublicKey as _;
    use rsa::traits::PublicKeyParts as _;

    use super::*;

    fn decode_hex(hex: &str) -> Vec<u8> {
        let filtered: Vec<u8> = hex
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        assert_eq!(filtered.len() % 2, 0);
        let mut out = Vec::with_capacity(filtered.len() / 2);
        for pair in filtered.chunks_exact(2) {
            let hi = (pair[0] as char).to_digit(16).expect("hex digit") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex digit") as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    /// RSA-2048 public key components and paired RS256 and PS256 signatures
    /// over `VECTOR_MESSAGE`.
    const VECTOR_MESSAGE: &[u8] = b"iam-tls rsa webpki verification vector";
    const VECTOR_PUB_2048_PKCS1_HEX: &str = "\
        3082010a02820101009148fbca29808d5780454326140160a49b5a7bd5baddd5b751ca63afabe3df\
        43fe08567cd3dd8693ec152cdb6e9b72bea94d687f3a087cb488e737149824b6f10cbcae42fba28c\
        1292eed697f5aa9bf4edb906dff187976bbc15ec8bd28616494048e4e51973b7be205df132ba32a3\
        c3fc581fbad8dd713e8c4cf0c7e2822e2fc47b42a1f730b5418cf12e081fe9def30e4ac424f709e6\
        3747b2080485c12fc3983bec536c8d06fbe46b156b98ee6e4ea7effac54dad075a47f7f41ad58083\
        46840c298428b6c8ac576885841032d62d58f8f3ce2b7406c2c22c30620905d748aa26924e204296\
        2cfd74646b1f832dbe6103f546d573409fc2c4be4c411980f90203010001";
    const VECTOR_RS256_SIG_HEX: &str = "\
        2577520e850ee90e43935ec7d7b156c08ce7d3283991ff44d56fd9895f2adc8cccbf4bd94333c003\
        1e83e685e3a634055f0af7f64b3a5ac24c5909039ff5c11c92ccf4cab3d1cb0fdc82a21349c0e895\
        8881fcd4ff2107e0cab79beee14a184eab9304c2b98bbea32f53d247f0dfab5c5fd5d79c134edd7a\
        c33c7286db2a9dbab8a0cd324bb11c0e3bb2a638ba873654ac39fc7e99dfe27236ea73707e713d1c\
        d513af2a303a259b33c4d79e5f4ce4ca1e5de9ad973170fc63dc6af954645e3ebc96dd4c093c0a00\
        49858de23b5e11361fdbddd6c8f566ab572f60a647919f106c96a031f595296a1b95914ac60dd153\
        2fdeac53d191c470030461516dcd8524";
    const VECTOR_PS256_SIG_HEX: &str = "\
        1b05fb5c1316178d994c66fd80b8a41c408c4ebf81383909f082613811ee15e028afd4b3c62a561e\
        f5dd676a925f48efa54db55dad49631c230f856275ee181156385b9576c8ea9ef32e9b4e7621ecf3\
        f51c7ecceb570b19aeea3fc0e70a7caae68601da5e97fde30ecc89b7fb0c6884cb575d8e8ba98ac5\
        cd7fbc945a16c7b443b5dc415acf05acc3050273d339a606710cdba88db045625ec318fa66c303df\
        496d1467db61f1adc246fa63db90db30d252ef50010163619e8a0316ac66ab3255d03807e5a5ced0\
        bcd32a1eb12ddda6f2583b4efa7887e9eb9dcf6d6cd660ba836f8a0b1ebfe702b96180b08917d10d\
        e05a3862b1b4761361e9cbf4bf862705";

    fn vector_2048_components() -> (Vec<u8>, Vec<u8>) {
        let pk = PublicKey::from_pkcs1_der(&decode_hex(VECTOR_PUB_2048_PKCS1_HEX))
            .expect("valid test PKCS#1 public key");
        (pk.n_bytes().into_vec(), pk.e_bytes().into_vec())
    }

    #[test]
    fn verifies_valid_rs256_and_ps256_vectors_and_rejects_cross_algorithm_and_tampering() {
        let (n, e) = vector_2048_components();
        let key = RsaVerifyingKey::from_components_be(&n, &e).expect("valid 2048-bit RSA key");
        assert_eq!(key.modulus_bits(), 2048);
        assert_eq!(key.modulus_bytes(), 256);

        let rs256_sig = decode_hex(VECTOR_RS256_SIG_HEX);
        let ps256_sig = decode_hex(VECTOR_PS256_SIG_HEX);

        assert!(key.verify_rs256(VECTOR_MESSAGE, &rs256_sig));
        assert!(key.verify_ps256(VECTOR_MESSAGE, &ps256_sig));

        // Cross-algorithm signatures must fail strictly.
        assert!(!key.verify_ps256(VECTOR_MESSAGE, &rs256_sig));
        assert!(!key.verify_rs256(VECTOR_MESSAGE, &ps256_sig));

        // Tampered message must fail.
        assert!(!key.verify_rs256(b"tampered message", &rs256_sig));
        assert!(!key.verify_ps256(b"tampered message", &ps256_sig));

        // Tampered signature byte must fail.
        let mut bad_rs = rs256_sig.clone();
        bad_rs[0] ^= 0x01;
        assert!(!key.verify_rs256(VECTOR_MESSAGE, &bad_rs));

        let mut bad_ps = ps256_sig.clone();
        bad_ps[255] ^= 0x80;
        assert!(!key.verify_ps256(VECTOR_MESSAGE, &bad_ps));

        // Wrong-length signatures must fail.
        assert!(!key.verify_rs256(VECTOR_MESSAGE, &rs256_sig[..255]));
        assert!(!key.verify_ps256(VECTOR_MESSAGE, &ps256_sig[..255]));
        let mut extended = rs256_sig.clone();
        extended.push(0);
        assert!(!key.verify_rs256(VECTOR_MESSAGE, &extended));
    }

    #[test]
    fn verifies_rfc_7520_section_4_1_rs256_vector() {
        // RFC 7520 Section 3.3 (Figure 3) public key and Section 4.1 (Figures 11 and 12).
        let n_b64 = concat!(
            "n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT",
            "-O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqV",
            "wGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-",
            "oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde",
            "3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuC",
            "LqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5g",
            "HdrNP5zw"
        );
        let e_b64 = "AQAB";
        let signing_input = concat!(
            "eyJhbGciOiJSUzI1NiIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9.",
            "SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IH",
            "lvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBk",
            "b24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcm",
            "UgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4"
        );
        let sig_b64 = concat!(
            "MRjdkly7_-oTPTS3AXP41iQIGKa80A0ZmTuV5MEaHoxnW2e5CZ5NlKtainoFmK",
            "ZopdHM1O2U4mwzJdQx996ivp83xuglII7PNDi84wnB-BDkoBwA78185hX-Es4J",
            "IwmDLJK3lfWRa-XtL0RnltuYv746iYTh_qHRD68BNt1uSNCrUCTJDt5aAE6x8w",
            "W1Kt9eRo4QPocSadnHXFxnt8Is9UzpERV0ePPQdLuW3IS_de3xyIrDaLGdjluP",
            "xUAhb6L2aXic1U12podGU0KLUQSE_oI-ZnmKJ3F4uOZDnd6QZWJushZ41Axf_f",
            "cIe8u9ipH84ogoree7vjbU5y18kDquDg"
        );

        let n = URL_SAFE_NO_PAD.decode(n_b64).expect("valid n");
        let e = URL_SAFE_NO_PAD.decode(e_b64).expect("valid e");
        let sig = URL_SAFE_NO_PAD.decode(sig_b64).expect("valid signature");

        let key = RsaVerifyingKey::from_components_be(&n, &e).expect("valid RFC 7520 RSA key");
        assert!(key.verify_rs256(signing_input.as_bytes(), &sig));
        assert!(!key.verify_ps256(signing_input.as_bytes(), &sig));
    }

    #[test]
    fn ps256_accepts_32_byte_salt_and_rejects_non_32_byte_salt() {
        use rsa::pss::{Signature as PssSignature, VerifyingKey as PssVerifyingKey};
        use rsa::signature::Verifier as _;

        let n_bytes = URL_SAFE_NO_PAD
            .decode(concat!(
                "n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT",
                "-O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqV",
                "wGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-",
                "oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde",
                "3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuC",
                "LqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5g",
                "HdrNP5zw"
            ))
            .unwrap();
        let e_bytes = URL_SAFE_NO_PAD.decode("AQAB").unwrap();
        let verifying = RsaVerifyingKey::from_components_be(&n_bytes, &e_bytes).unwrap();
        let auto_pss = PssVerifyingKey::<Sha256>::new_with_auto_salt_len(verifying.inner.clone());

        let msg = b"rfc 7518 section 3.5 salt length check";

        // Precomputed RFC 8017 RSASSA-PSS SHA-256 signatures under the RFC 7520
        // Figure 4 RSA-2048 key with 32-byte, 20-byte, and 0-byte salts.
        let sig_32 = decode_hex(
            "451abdc07ea56ee7098d9c44f7f9009c90e0e34435652a75bc48e134267c684b\
             1af25799de7d2adb7b22a2dbc76750c7b7f037d567f81973199660d1f228e2ae\
             8a7a3aa268f2f374a667eed885a00f95851f28b5b05db67032439e26ee729b92\
             ba7d9ff2ce09c2ab802405bd1fad55ee1b8467d1e81b7e4dc26e79e1d8a294d0\
             ad114a33d44c0a2e91134f54c89ac39f2a50e480b37f06c18e7adca39c775aa2\
             e9b73e5e47bd7a4e14b9f7878c4d447c64d2b2c59d8804a379715094a4f04078\
             d3df983ba3f3e92adc196f2e7bd33593347feac12ff9db62906017dba47604ab\
             ab9c58ef825dd1d784d6ba037888a413807517db7c72d993e5c272ae34df28ba",
        );
        let sig_20 = decode_hex(
            "94f03cb6991f075bf40dd608e69af6711034569a9654e575c097a5f4fbaa750f\
             1483c14991db965a3c8381b092a0f87f7fcd980fb08b0513a8e3509a20c2bd4e\
             79e187f06fcd787be83b56d4534ec0f040fee96221fc7aa525151c855aec5058\
             1bf51dbb0a908946d33e249b990d6a7dbd44705d3e5fc675d9001b038e684bb9\
             352eca51f0bb49d48557a1f90396440145f075e1703b0b62267e8bb14ec59c47\
             c4a3ada6eee6294fdc374789499dfc0132c8030f303a8836765ac96288645fd7\
             45c7fa5a47f1ca5a0c2a2761f9d43b4fe813f64935693e7a65e77cc5dedf2dbe\
             eab9c2e9e60cbbc87b2e7fd4a60eda146869a4e49be21c4a874027a18ea20bd0",
        );
        let sig_0 = decode_hex(
            "05f074d97f7660d0cbb6ef9ebc6db70eb6bc6a51b5c8e6ca37c6d6274ac99f9a\
             9bb1bd3905c757bab9332b004907d90803ab0029f428a0df898cd6996fa89a73\
             4933e104b2aa46e026faafde9f0293c8d1cecb978f8ea3be6cca4ad536ddc1c8\
             ec80b5f9d03d833ab244ce92d660d669822f46b3edb211a92c459ad43420c444\
             18ad4b8d5154b3ed701ec45c92ee9c9645d3b8fded8766d6de67218d6f6c494a\
             03612ade371040f4305128c67639a8d1f447e81d620594fff6b5d106fc03cc82\
             092df4bc0e41ecb47e6ac19b2bd19f606ce0e26e539db9d27d4d67d76b1ece8e\
             1c045852e03ad89d61f73ebbe9799b19bcdddae4cd9117c746140f320be0ae26",
        );

        // Confirm all three are mathematically valid RSA-PSS-SHA256 signatures.
        assert!(
            auto_pss
                .verify(msg, &PssSignature::try_from(sig_32.as_slice()).unwrap())
                .is_ok()
        );
        assert!(
            auto_pss
                .verify(msg, &PssSignature::try_from(sig_20.as_slice()).unwrap())
                .is_ok()
        );
        assert!(
            auto_pss
                .verify(msg, &PssSignature::try_from(sig_0.as_slice()).unwrap())
                .is_ok()
        );

        // RFC 7518 section 3.5 PS256 must accept 32-byte salt only.
        assert!(verifying.verify_ps256(msg, &sig_32));
        assert!(
            !verifying.verify_ps256(msg, &sig_20),
            "PS256 must reject 20-byte salt"
        );
        assert!(
            !verifying.verify_ps256(msg, &sig_0),
            "PS256 must reject 0-byte salt"
        );
    }

    #[test]
    fn rejects_invalid_modulus_and_exponent_bounds_and_encodings() {
        let (valid_n, valid_e) = vector_2048_components();

        // Empty slices.
        assert_eq!(
            RsaVerifyingKey::from_components_be(&[], &valid_e),
            Err(RsaKeyError::EmptyComponent)
        );
        assert_eq!(
            RsaVerifyingKey::from_components_be(&valid_n, &[]),
            Err(RsaKeyError::EmptyComponent)
        );

        // Leading zero bytes (RFC 7518 section 6.3.1.1).
        let mut padded_n = vec![0_u8];
        padded_n.extend_from_slice(&valid_n);
        assert_eq!(
            RsaVerifyingKey::from_components_be(&padded_n, &valid_e),
            Err(RsaKeyError::LeadingZero)
        );
        assert_eq!(
            RsaVerifyingKey::from_components_be(&valid_n, &[0x00, 0x01, 0x00, 0x01]),
            Err(RsaKeyError::LeadingZero)
        );

        // Sub-2048-bit modulus (1024-bit and 2047-bit).
        let mut n_1024 = vec![0x80_u8; 128];
        n_1024[127] = 0x01;
        assert_eq!(
            RsaVerifyingKey::from_components_be(&n_1024, &valid_e),
            Err(RsaKeyError::ModulusOutOfRange)
        );
        let mut n_2047 = vec![0xff_u8; 256];
        n_2047[0] = 0x7f;
        assert_eq!(
            RsaVerifyingKey::from_components_be(&n_2047, &valid_e),
            Err(RsaKeyError::ModulusOutOfRange)
        );

        // Greater than 4096-bit modulus.
        let mut n_4104 = vec![0x80_u8; 513];
        n_4104[512] = 0x01;
        assert_eq!(
            RsaVerifyingKey::from_components_be(&n_4104, &valid_e),
            Err(RsaKeyError::ModulusOutOfRange)
        );

        // Exact 4096-bit odd modulus succeeds.
        let mut n_4096 = vec![0x80_u8; 512];
        n_4096[511] = 0x01;
        let key_4096 =
            RsaVerifyingKey::from_components_be(&n_4096, &valid_e).expect("valid 4096-bit modulus");
        assert_eq!(key_4096.modulus_bits(), 4096);
        assert_eq!(key_4096.modulus_bytes(), 512);

        // Even modulus rejected.
        let mut even_n = valid_n.clone();
        even_n[255] &= !1;
        assert_eq!(
            RsaVerifyingKey::from_components_be(&even_n, &valid_e),
            Err(RsaKeyError::EvenModulus)
        );

        // Weak exponent e = 3 rejected.
        assert_eq!(
            RsaVerifyingKey::from_components_be(&valid_n, &[3]),
            Err(RsaKeyError::ExponentOutOfRange)
        );
        // Exponent 65535 (just below 65537) rejected.
        assert_eq!(
            RsaVerifyingKey::from_components_be(&valid_n, &[0xff, 0xff]),
            Err(RsaKeyError::ExponentOutOfRange)
        );
        // Even exponent > 65537 rejected.
        assert_eq!(
            RsaVerifyingKey::from_components_be(&valid_n, &[0x01, 0x00, 0x02]),
            Err(RsaKeyError::EvenExponent)
        );
        // Oversized exponent (> 8 bytes) rejected.
        assert_eq!(
            RsaVerifyingKey::from_components_be(&valid_n, &[1, 0, 0, 0, 0, 0, 0, 0, 1]),
            Err(RsaKeyError::ExponentOutOfRange)
        );
        // Exponent above RSA_MAX_EXPONENT (2^33 - 1) rejected.
        let over_max_e = (RSA_MAX_EXPONENT + 2).to_be_bytes();
        let trimmed_over_max = &over_max_e[over_max_e.iter().position(|&b| b != 0).unwrap()..];
        assert_eq!(
            RsaVerifyingKey::from_components_be(&valid_n, trimmed_over_max),
            Err(RsaKeyError::ExponentOutOfRange)
        );
    }
}
