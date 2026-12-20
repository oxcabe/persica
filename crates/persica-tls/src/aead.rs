//! TLS 1.3 AEAD record protection and cipher suite definitions for `rustls`.

use aes_gcm::aead::{AeadInOut, KeyInit, Tag};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SupportedCipherSuite, Tls13CipherSuite,
};

use crate::hash::{SHA256, SHA384};
use crate::hmac::{HKDF_SHA256, HKDF_SHA384};

/// Authentication tag length in bytes for all supported TLS 1.3 AEAD algorithms.
const TAG_LEN: usize = 16;

/// TLS 1.3 cipher suite `TLS_AES_128_GCM_SHA256` (`0x1301`).
///
/// # Security invariant
///
/// Enforces the 2^24 record confidentiality limit per `draft-irtf-cfrg-aead-limits`,
/// uses TLS 1.3 sequence-XOR nonces, and zeroizes AES key schedules on drop.
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HKDF_SHA256,
        aead_alg: &Aes128GcmAead,
        quic: None,
    });

/// TLS 1.3 cipher suite `TLS_AES_256_GCM_SHA384` (`0x1302`).
///
/// # Security invariant
///
/// Enforces the 2^24 record confidentiality limit per `draft-irtf-cfrg-aead-limits`,
/// uses TLS 1.3 sequence-XOR nonces, and zeroizes AES key schedules on drop.
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
            hash_provider: &SHA384,
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HKDF_SHA384,
        aead_alg: &Aes256GcmAead,
        quic: None,
    });

/// TLS 1.3 cipher suite `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
///
/// # Security invariant
///
/// Uses TLS 1.3 sequence-XOR nonces and zeroizes ChaCha20 key material on drop.
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &HKDF_SHA256,
        aead_alg: &ChaCha20Poly1305Aead,
        quic: None,
    });

struct Aes128GcmAead;
struct Aes256GcmAead;
struct ChaCha20Poly1305Aead;

struct Tls13Cipher<C> {
    cipher: C,
    iv: Iv,
}

impl<C> MessageEncrypter for Tls13Cipher<C>
where
    C: AeadInOut + Send + Sync + 'static,
    aes_gcm::aead::Nonce<C>: From<[u8; 12]>,
{
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let Some(total_len) = msg.payload.len().checked_add(1 + TAG_LEN) else {
            return Err(Error::EncryptError);
        };
        if total_len > usize::from(u16::MAX) {
            return Err(Error::EncryptError);
        }

        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let nonce = aes_gcm::aead::Nonce::<C>::from(Nonce::new(&self.iv, seq).0);
        let aad = make_tls13_aad(total_len);
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, &aad, payload.as_mut().into())
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(tag.as_slice());

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len.saturating_add(1 + TAG_LEN)
    }
}

impl<C> MessageDecrypter for Tls13Cipher<C>
where
    C: AeadInOut + Send + Sync + 'static,
    aes_gcm::aead::Nonce<C>: From<[u8; 12]>,
    Tag<C>: From<[u8; TAG_LEN]>,
{
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        if payload.len() > usize::from(u16::MAX) {
            return Err(Error::DecryptError);
        }
        let Some(plain_len) = payload.len().checked_sub(TAG_LEN) else {
            return Err(Error::DecryptError);
        };

        let nonce = aes_gcm::aead::Nonce::<C>::from(Nonce::new(&self.iv, seq).0);
        let aad = make_tls13_aad(payload.len());
        let (ciphertext, tag_slice) = payload.split_at_mut(plain_len);
        let tag_bytes: [u8; TAG_LEN] = (&*tag_slice).try_into().map_err(|_| Error::DecryptError)?;
        let tag = Tag::<C>::from(tag_bytes);

        self.cipher
            .decrypt_inout_detached(&nonce, &aad, ciphertext.into(), &tag)
            .map_err(|_| Error::DecryptError)?;

        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}

impl Tls13AeadAlgorithm for Aes128GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let cipher = Aes128Gcm::new_from_slice(key.as_ref())
            .expect("rustls supplies a 16-byte AES-128-GCM key");
        Box::new(Tls13Cipher { cipher, iv })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let cipher = Aes128Gcm::new_from_slice(key.as_ref())
            .expect("rustls supplies a 16-byte AES-128-GCM key");
        Box::new(Tls13Cipher { cipher, iv })
    }

    fn key_len(&self) -> usize {
        16
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv })
    }
}

impl Tls13AeadAlgorithm for Aes256GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .expect("rustls supplies a 32-byte AES-256-GCM key");
        Box::new(Tls13Cipher { cipher, iv })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .expect("rustls supplies a 32-byte AES-256-GCM key");
        Box::new(Tls13Cipher { cipher, iv })
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv })
    }
}

impl Tls13AeadAlgorithm for ChaCha20Poly1305Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref())
            .expect("rustls supplies a 32-byte ChaCha20-Poly1305 key");
        Box::new(Tls13Cipher { cipher, iv })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref())
            .expect("rustls supplies a 32-byte ChaCha20-Poly1305 key");
        Box::new(Tls13Cipher { cipher, iv })
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::cipher::OutboundChunks;

    use super::*;

    fn test_aead_round_trip_and_tamper(suite: SupportedCipherSuite) {
        let tls13 = suite.tls13().expect("TLS 1.3 suite");
        let key_len = tls13.aead_alg.key_len();
        let raw_key = [0x42_u8; 32];
        let iv_bytes = [0x13_u8; 12];

        // Exercise Tls13Cipher directly for exact key_len (16 or 32) and full trait checks.
        let mut enc: Box<dyn MessageEncrypter> = match key_len {
            16 => Box::new(Tls13Cipher {
                cipher: Aes128Gcm::new_from_slice(&raw_key[..16]).expect("16-byte key"),
                iv: Iv::from(iv_bytes),
            }),
            32 if suite.suite() == CipherSuite::TLS13_AES_256_GCM_SHA384 => Box::new(Tls13Cipher {
                cipher: Aes256Gcm::new_from_slice(&raw_key).expect("32-byte key"),
                iv: Iv::from(iv_bytes),
            }),
            32 => Box::new(Tls13Cipher {
                cipher: ChaCha20Poly1305::new_from_slice(&raw_key).expect("32-byte key"),
                iv: Iv::from(iv_bytes),
            }),
            _ => unreachable!(),
        };
        let mut dec: Box<dyn MessageDecrypter> = match key_len {
            16 => Box::new(Tls13Cipher {
                cipher: Aes128Gcm::new_from_slice(&raw_key[..16]).expect("16-byte key"),
                iv: Iv::from(iv_bytes),
            }),
            32 if suite.suite() == CipherSuite::TLS13_AES_256_GCM_SHA384 => Box::new(Tls13Cipher {
                cipher: Aes256Gcm::new_from_slice(&raw_key).expect("32-byte key"),
                iv: Iv::from(iv_bytes),
            }),
            32 => Box::new(Tls13Cipher {
                cipher: ChaCha20Poly1305::new_from_slice(&raw_key).expect("32-byte key"),
                iv: Iv::from(iv_bytes),
            }),
            _ => unreachable!(),
        };

        let plaintext = b"hello tls 1.3 aead record";
        let outbound = OutboundPlainMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_3,
            payload: OutboundChunks::Single(plaintext),
        };
        assert_eq!(
            enc.encrypted_payload_len(plaintext.len()),
            plaintext.len() + 1 + TAG_LEN
        );

        let encrypted = enc.encrypt(outbound, 7).expect("encrypt succeeds");
        assert_eq!(encrypted.typ, ContentType::ApplicationData);
        assert_eq!(encrypted.version, ProtocolVersion::TLSv1_2);
        assert_eq!(
            encrypted.payload.as_ref().len(),
            plaintext.len() + 1 + TAG_LEN
        );

        // Round-trip decrypt with matching sequence number.
        let mut buf = encrypted.payload.as_ref().to_vec();
        let decrypted = dec
            .decrypt(
                InboundOpaqueMessage::new(encrypted.typ, encrypted.version, &mut buf),
                7,
            )
            .expect("decrypt succeeds");
        assert_eq!(decrypted.typ, ContentType::ApplicationData);
        assert_eq!(decrypted.version, ProtocolVersion::TLSv1_3);
        assert_eq!(decrypted.payload, plaintext);

        // Wrong sequence number fails authentication (proves nonce XORing).
        let mut wrong_seq = encrypted.payload.as_ref().to_vec();
        assert!(
            dec.decrypt(
                InboundOpaqueMessage::new(encrypted.typ, encrypted.version, &mut wrong_seq),
                8,
            )
            .is_err()
        );

        // Bit-flipped ciphertext fails authentication.
        let mut tampered_ct = encrypted.payload.as_ref().to_vec();
        tampered_ct[0] ^= 0x01;
        assert!(
            dec.decrypt(
                InboundOpaqueMessage::new(encrypted.typ, encrypted.version, &mut tampered_ct),
                7,
            )
            .is_err()
        );

        // Bit-flipped tag fails authentication.
        let mut tampered_tag = encrypted.payload.as_ref().to_vec();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x80;
        assert!(
            dec.decrypt(
                InboundOpaqueMessage::new(encrypted.typ, encrypted.version, &mut tampered_tag),
                7,
            )
            .is_err()
        );

        // Truncated record shorter than tag fails cleanly without panic.
        let mut truncated = vec![0_u8; TAG_LEN - 1];
        assert!(
            dec.decrypt(
                InboundOpaqueMessage::new(encrypted.typ, encrypted.version, &mut truncated),
                7,
            )
            .is_err()
        );

        // Oversized plaintext exceeding the u16 record ceiling fails cleanly without panic.
        let oversized_plain = vec![0_u8; usize::from(u16::MAX) - TAG_LEN];
        assert!(matches!(
            enc.encrypt(
                OutboundPlainMessage {
                    typ: ContentType::ApplicationData,
                    version: ProtocolVersion::TLSv1_3,
                    payload: OutboundChunks::Single(&oversized_plain),
                },
                9,
            ),
            Err(Error::EncryptError)
        ));

        // Oversized ciphertext exceeding u16::MAX fails before AAD construction.
        let mut oversized_ct = vec![0_u8; usize::from(u16::MAX) + 1];
        assert!(matches!(
            dec.decrypt(
                InboundOpaqueMessage::new(encrypted.typ, encrypted.version, &mut oversized_ct),
                9,
            ),
            Err(Error::DecryptError)
        ));
    }

    #[test]
    fn all_three_tls13_aead_suites_round_trip_and_reject_tampering() {
        test_aead_round_trip_and_tamper(TLS13_AES_128_GCM_SHA256);
        test_aead_round_trip_and_tamper(TLS13_AES_256_GCM_SHA384);
        test_aead_round_trip_and_tamper(TLS13_CHACHA20_POLY1305_SHA256);
    }
}
