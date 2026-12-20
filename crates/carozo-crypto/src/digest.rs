//! SHA-256, SHA-384, SHA-512, SHAKE256, and HMAC-SHA256 primitives.

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use shake::{ExtendableOutput as _, Shake256, XofReader as _};

/// The length of a SHA-256 digest, in bytes.
///
/// RFC 6234 section 1 fixes the output at 256 bits, so the digest is always
/// 32 bytes and never a truncated prefix.
pub const SHA256_LENGTH: usize = 32;

/// The length of a SHA-384 digest, in bytes.
///
/// RFC 6234 section 1 fixes the output at 384 bits, used by OpenID Connect
/// `at_hash` derivation for `ES384` tokens.
pub const SHA384_LENGTH: usize = 48;

/// The length of a SHA-512 digest, in bytes.
///
/// RFC 6234 section 1 fixes the output at 512 bits, used by OpenID Connect
/// `at_hash` derivation for `Ed25519` tokens.
pub const SHA512_LENGTH: usize = 64;

/// The length of the left-most half of a 512-bit SHAKE256 digest, in bytes.
///
/// Used by OpenID Connect `at_hash` derivation for RFC 9964 `ML-DSA` tokens.
pub const SHAKE256_AT_HASH_LENGTH: usize = 32;

/// Returns the SHA-256 digest of a byte slice.
///
/// The returned digest matches RFC 6234 section 1 and serves PKCE S256 code
/// challenge derivation, token and authorization-code hashing at rest, and
/// general SHA-256 hashing. This module also exposes chunked SHA-256
/// ([`sha256_chunks`]), SHA-384 ([`sha384`]), SHA-512 ([`sha512`]), SHAKE256
/// ([`shake256_32`]), and HMAC-SHA256 ([`hmac_sha256`] and
/// [`hmac_sha256_chunks`]) helpers.
///
/// # Security invariant
///
/// The returned value is a hash and never a credential. This function reads no
/// clock, no environment, and no entropy source, so the same input always
/// produces the same 32 bytes and a caller cannot mistake the value for
/// a fresh secret. The function decides nothing about what the value names:
/// the caller states whether the digest is a challenge, a lookup key, or a
/// stored record, and nobody authenticates a principal by possessing a digest
/// alone. Hash comparison belongs to the caller, which holds the expected value
/// and compares in constant time where the comparison decides access.
///
/// # Examples
///
/// ```
/// use carozo_crypto::sha256;
///
/// let digest = sha256(b"abc");
/// assert_eq!(digest.len(), 32);
/// ```
#[must_use]
pub fn sha256(input: &[u8]) -> [u8; SHA256_LENGTH] {
    Sha256::digest(input).into()
}

/// Returns the SHA-256 digest over a sequence of byte slices without
/// allocating an intermediate buffer.
///
/// The result equals [`sha256`] over the concatenation of all slices in
/// `chunks`. An empty chunk slice produces the RFC 6234 digest of the empty
/// input.
///
/// # Security invariant
///
/// This function is a pure deterministic hash with zero ambient IO, clock, or
/// entropy access. Callers must compare digests in constant time when a digest
/// comparison governs an authentication or authorization decision.
///
/// # Examples
///
/// ```
/// use carozo_crypto::{sha256, sha256_chunks};
///
/// assert_eq!(sha256_chunks(&[b"a", b"bc"]), sha256(b"abc"));
/// ```
#[must_use]
pub fn sha256_chunks(chunks: &[&[u8]]) -> [u8; SHA256_LENGTH] {
    let mut hasher = Sha256::new();
    for chunk in chunks {
        hasher.update(chunk);
    }
    hasher.finalize().into()
}

/// Returns the SHA-384 digest of a byte slice (RFC 6234 section 1).
///
/// # Security invariant
///
/// Pure deterministic hash with no ambient IO or entropy access.
#[must_use]
pub fn sha384(input: &[u8]) -> [u8; SHA384_LENGTH] {
    Sha384::digest(input).into()
}

/// Returns the SHA-512 digest of a byte slice (RFC 6234 section 1).
///
/// # Security invariant
///
/// Pure deterministic hash with no ambient IO or entropy access.
#[must_use]
pub fn sha512(input: &[u8]) -> [u8; SHA512_LENGTH] {
    Sha512::digest(input).into()
}

/// Returns the first 32 bytes of the SHAKE256 extendable-output function over
/// `input` (FIPS 202 section 6.2).
///
/// This output equals the left-most half of a 64-byte (512-bit) SHAKE256
/// digest as specified for OpenID Connect `at_hash` derivation under RFC 9964
/// `ML-DSA` signing algorithms.
///
/// # Security invariant
///
/// Pure deterministic extendable-output hash with no ambient IO, clock, or
/// entropy access.
#[must_use]
pub fn shake256_32(input: &[u8]) -> [u8; SHAKE256_AT_HASH_LENGTH] {
    use shake::Update as _;

    let mut hasher = Shake256::default();
    hasher.update(input);
    let mut reader = hasher.finalize_xof();
    let mut output = [0_u8; SHAKE256_AT_HASH_LENGTH];
    reader.read(&mut output);
    output
}

/// Computes the HMAC-SHA256 authentication tag over `data` using `key`
/// (RFC 2104 and RFC 4231).
///
/// # Security invariant
///
/// This function is a pure deterministic MAC with zero ambient IO, clock, or
/// entropy access. Callers supply the secret key explicitly, zeroize the key
/// buffer on drop, and compare authentication tags in constant time when
/// verifying received tokens or nonces.
///
/// # Examples
///
/// ```
/// use carozo_crypto::hmac_sha256;
///
/// let tag = hmac_sha256(b"key", b"message");
/// assert_eq!(tag.len(), 32);
/// ```
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SHA256_LENGTH] {
    hmac_sha256_chunks(key, &[data])
}

/// Computes the HMAC-SHA256 authentication tag over a sequence of byte slices
/// using `key` without allocating an intermediate buffer (RFC 2104 and
/// RFC 4231).
///
/// The result equals [`hmac_sha256`] over the concatenation of all slices in
/// `chunks`.
///
/// # Security invariant
///
/// This function is a pure deterministic MAC with zero ambient IO, clock, or
/// entropy access. Callers supply the secret key explicitly, zeroize the key
/// buffer on drop, and compare authentication tags in constant time when
/// verifying received tokens or nonces.
///
/// # Examples
///
/// ```
/// use carozo_crypto::{hmac_sha256, hmac_sha256_chunks};
///
/// assert_eq!(
///     hmac_sha256_chunks(b"key", &[b"mes", b"sage"]),
///     hmac_sha256(b"key", b"message")
/// );
/// ```
#[must_use]
pub fn hmac_sha256_chunks(key: &[u8], chunks: &[&[u8]]) -> [u8; SHA256_LENGTH] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    for chunk in chunks {
        mac.update(chunk);
    }
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The empty input, which the padding of RFC 6234 section 4.1 extends to a
    /// full block. The digest is the value that RFC 8017 appendix B.1 prints
    /// for the empty label.
    const EMPTY_DIGEST: [u8; SHA256_LENGTH] = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];

    /// RFC 6234 section 8.5 defines `TEST1` as this one-block message. The
    /// digest is the output that the driver of that section prints.
    const ABC_DIGEST: [u8; SHA256_LENGTH] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];

    /// The `TEST2_1` message of RFC 6234 section 8.5, which spans two blocks
    /// because the padding crosses a block boundary.
    const TWO_BLOCK: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";

    /// The digest that the driver of RFC 6234 section 8.5 prints for
    /// `TEST2_1`.
    const TWO_BLOCK_DIGEST: [u8; SHA256_LENGTH] = [
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60,
        0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb,
        0x06, 0xc1,
    ];

    #[test]
    fn the_empty_input_matches_rfc_6234() {
        assert_eq!(sha256(b""), EMPTY_DIGEST);
    }

    #[test]
    fn one_block_input_matches_rfc_6234() {
        assert_eq!(sha256(b"abc"), ABC_DIGEST);
    }

    #[test]
    fn two_block_input_matches_rfc_6234() {
        assert_eq!(sha256(TWO_BLOCK), TWO_BLOCK_DIGEST);
    }

    #[test]
    fn one_bit_of_difference_changes_the_digest() {
        let mut flipped = *b"abc";
        flipped[2] ^= 0b0000_0001;
        assert_ne!(sha256(b"abc"), sha256(&flipped));
        assert_ne!(sha256(b""), sha256(b"\0"));
    }

    #[test]
    fn rfc_4231_hmac_sha256_known_answer_vectors() {
        fn decode_hex(hex: &str) -> Vec<u8> {
            assert!(hex.len().is_multiple_of(2));
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
                .collect()
        }

        // RFC 4231 section 4.2: Test Case 1
        assert_eq!(
            hmac_sha256(&[0x0b; 20], b"Hi There").as_slice(),
            decode_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
                .as_slice()
        );

        // RFC 4231 section 4.3: Test Case 2
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?").as_slice(),
            decode_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
                .as_slice()
        );

        // RFC 4231 section 4.4: Test Case 3
        assert_eq!(
            hmac_sha256(&[0xaa; 20], &[0xdd; 50]).as_slice(),
            decode_hex("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")
                .as_slice()
        );

        // RFC 4231 section 4.5: Test Case 4
        let key4 = decode_hex("0102030405060708090a0b0c0d0e0f10111213141516171819");
        assert_eq!(
            hmac_sha256(&key4, &[0xcd; 50]).as_slice(),
            decode_hex("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b")
                .as_slice()
        );

        // RFC 4231 section 4.7: Test Case 6 (key larger than block size)
        assert_eq!(
            hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .as_slice(),
            decode_hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
                .as_slice()
        );

        // RFC 4231 section 4.8: Test Case 7 (both key and data larger than block size)
        assert_eq!(
            hmac_sha256(
                &[0xaa; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            )
            .as_slice(),
            decode_hex("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2")
                .as_slice()
        );
    }

    #[test]
    fn sha256_chunks_matches_concatenated_sha256_including_empty_inputs() {
        assert_eq!(sha256_chunks(&[]), EMPTY_DIGEST);
        assert_eq!(sha256_chunks(&[b""]), EMPTY_DIGEST);
        assert_eq!(sha256_chunks(&[b"", b"", b""]), EMPTY_DIGEST);
        assert_eq!(sha256_chunks(&[b"a", b"", b"bc"]), ABC_DIGEST);
        assert_eq!(
            sha256_chunks(&[&TWO_BLOCK[..17], b"", &TWO_BLOCK[17..41], &TWO_BLOCK[41..]]),
            TWO_BLOCK_DIGEST
        );
    }

    #[test]
    fn hmac_sha256_chunks_matches_concatenated_hmac_sha256_including_empty_inputs() {
        assert_eq!(hmac_sha256_chunks(b"key", &[]), hmac_sha256(b"key", b""));
        assert_eq!(
            hmac_sha256_chunks(b"key", &[b"", b""]),
            hmac_sha256(b"key", b"")
        );
        assert_eq!(
            hmac_sha256_chunks(b"Jefe", &[b"what do ya ", b"", b"want for nothing?"]),
            hmac_sha256(b"Jefe", b"what do ya want for nothing?")
        );
    }

    #[test]
    fn sha384_and_shake256_match_nist_known_answer_vectors() {
        // FIPS 180-4 SHA-384("abc")
        let expected_sha384: [u8; SHA384_LENGTH] = [
            0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6,
            0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a,
            0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba,
            0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
        ];
        assert_eq!(sha384(b"abc"), expected_sha384);

        // FIPS 202 SHAKE256("", 256 bits)
        let expected_shake_empty: [u8; SHAKE256_AT_HASH_LENGTH] = [
            0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e,
            0xeb, 0x24, 0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82, 0xb5, 0x0c, 0x27, 0x64,
            0x6e, 0xd5, 0x76, 0x2f,
        ];
        assert_eq!(shake256_32(b""), expected_shake_empty);

        // FIPS 202 SHAKE256("abc", 256 bits)
        let expected_shake_abc: [u8; SHAKE256_AT_HASH_LENGTH] = [
            0x48, 0x33, 0x66, 0x60, 0x13, 0x60, 0xa8, 0x77, 0x1c, 0x68, 0x63, 0x08, 0x0c, 0xc4,
            0x11, 0x4d, 0x8d, 0xb4, 0x45, 0x30, 0xf8, 0xf1, 0xe1, 0xee, 0x4f, 0x94, 0xea, 0x37,
            0xe7, 0x8b, 0x57, 0x39,
        ];
        assert_eq!(shake256_32(b"abc"), expected_shake_abc);
    }

    proptest! {
        /// The digest is a function of the input alone, so two calls over one
        /// value agree and the length is fixed.
        #[test]
        fn the_digest_depends_on_the_input_alone(input in proptest::collection::vec(any::<u8>(), 0..128)) {
            let first = sha256(&input);
            let second = sha256(&input);
            prop_assert_eq!(first, second);
            prop_assert_eq!(first.len(), SHA256_LENGTH);
        }

        /// Chunked SHA-256 matches single-slice SHA-256 over the concatenated
        /// bytes for any split, including empty chunk lists and empty slices.
        #[test]
        fn sha256_chunks_matches_concatenated_sha256(
            chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..16),
        ) {
            let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
            let joined: Vec<u8> = chunks.iter().flatten().copied().collect();
            prop_assert_eq!(sha256_chunks(&refs), sha256(&joined));
        }

        /// HMAC-SHA256 is deterministic and flips its tag when one bit changes
        /// in either the key or the data.
        #[test]
        fn hmac_sha256_is_deterministic_and_sensitive(
            key in proptest::collection::vec(any::<u8>(), 1..=96),
            data in proptest::collection::vec(any::<u8>(), 1..=128),
        ) {
            let tag = hmac_sha256(&key, &data);
            prop_assert_eq!(tag, hmac_sha256(&key, &data));
            let mut altered_key = key.clone();
            altered_key[0] ^= 0x01;
            prop_assert_ne!(tag, hmac_sha256(&altered_key, &data));
            let mut altered_data = data.clone();
            altered_data[0] ^= 0x01;
            prop_assert_ne!(tag, hmac_sha256(&key, &altered_data));
        }

        /// Chunked HMAC-SHA256 matches single-slice HMAC-SHA256 over the
        /// concatenated bytes for any key and chunk split.
        #[test]
        fn hmac_sha256_chunks_matches_concatenated_hmac_sha256(
            key in proptest::collection::vec(any::<u8>(), 0..=140),
            chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..16),
        ) {
            let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
            let joined: Vec<u8> = chunks.iter().flatten().copied().collect();
            prop_assert_eq!(hmac_sha256_chunks(&key, &refs), hmac_sha256(&key, &joined));
        }
    }
}
