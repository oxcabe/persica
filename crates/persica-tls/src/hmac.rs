//! HMAC-SHA256, HMAC-SHA384, and TLS 1.3 HKDF adapters for `rustls`.

use hmac::digest::block_api::EagerHash;
use hmac::{Hmac as RustCryptoHmac, KeyInit as _, Mac as _};
use rustls::crypto::hmac::{Hmac, Key, Tag};
use rustls::crypto::tls13::HkdfUsingHmac;
use sha2::{Sha256, Sha384};

/// Static HMAC-SHA256 provider.
pub(crate) static HMAC_SHA256: HmacSha256 = HmacSha256;

/// Static HMAC-SHA384 provider.
pub(crate) static HMAC_SHA384: HmacSha384 = HmacSha384;

/// Static TLS 1.3 HKDF-SHA256 provider.
pub(crate) static HKDF_SHA256: HkdfUsingHmac<'static> = HkdfUsingHmac(&HMAC_SHA256);

/// Static TLS 1.3 HKDF-SHA384 provider.
pub(crate) static HKDF_SHA384: HkdfUsingHmac<'static> = HkdfUsingHmac(&HMAC_SHA384);

/// Pure-Rust HMAC-SHA256 provider.
pub(crate) struct HmacSha256;

/// Pure-Rust HMAC-SHA384 provider.
pub(crate) struct HmacSha384;

struct HmacKey<D: EagerHash> {
    mac: RustCryptoHmac<D>,
    tag_len: usize,
}

impl<D> Key for HmacKey<D>
where
    D: EagerHash + Send + Sync + 'static,
    RustCryptoHmac<D>: Clone + Send + Sync,
{
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> Tag {
        let mut mac = self.mac.clone();
        mac.update(first);
        for slice in middle {
            mac.update(slice);
        }
        mac.update(last);
        let result = mac.finalize().into_bytes();
        Tag::new(&result)
    }

    fn tag_len(&self) -> usize {
        self.tag_len
    }
}

impl Hmac for HmacSha256 {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        let mac = RustCryptoHmac::<Sha256>::new_from_slice(key)
            .expect("HMAC-SHA256 accepts arbitrary key lengths");
        Box::new(HmacKey { mac, tag_len: 32 })
    }

    fn hash_output_len(&self) -> usize {
        32
    }
}

impl Hmac for HmacSha384 {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        let mac = RustCryptoHmac::<Sha384>::new_from_slice(key)
            .expect("HMAC-SHA384 accepts arbitrary key lengths");
        Box::new(HmacKey { mac, tag_len: 48 })
    }

    fn hash_output_len(&self) -> usize {
        48
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::tls13::Hkdf as _;

    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use core::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[test]
    fn hmac_sha256_and_sha384_match_rfc_4231_test_case_2() {
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";

        // RFC 4231 Section 4.3 Test Case 2 (HMAC-SHA-256)
        let tag256 = HMAC_SHA256.with_key(key).sign_concat(
            &data[..5],
            &[&data[5..15], &data[15..20]],
            &data[20..],
        );
        assert_eq!(
            hex(tag256.as_ref()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Section 4.3 Test Case 2 (HMAC-SHA-384)
        let tag384 = HMAC_SHA384.with_key(key).sign(&[data]);
        assert_eq!(
            hex(tag384.as_ref()),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        );
    }

    #[test]
    fn hkdf_sha256_matches_rfc_5869_test_case_1() {
        let ikm = [0x0b_u8; 22];
        let salt: [u8; 13] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];

        let expander = HKDF_SHA256.extract_from_secret(Some(&salt), &ikm);
        let mut okm = [0_u8; 42];
        expander
            .expand_slice(&[&info[..4], &info[4..]], &mut okm)
            .expect("RFC 5869 expand succeeds");
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }
}
