//! Private key loading and TLS 1.3 handshake signing with native
//! `SubjectPublicKeyInfo` reporting.

use core::fmt;
use std::sync::Arc;

use ed25519_dalek::Signer as _;
use ed25519_dalek::pkcs8::DecodePrivateKey as _;
use rustls::crypto::KeyProvider;
use rustls::pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer, alg_id};
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

/// Pure-Rust [`KeyProvider`] supporting `P-256`, `P-384`, and `Ed25519` keys.
#[derive(Debug)]
pub(crate) struct PureRustKeyProvider;

/// Static [`KeyProvider`] handle for `persica-tls`.
pub(crate) static KEY_PROVIDER: PureRustKeyProvider = PureRustKeyProvider;

/// Parses a DER-encoded `P-256`, `P-384`, or `Ed25519` private key into a
/// [`SigningKey`] that reports its derived `SubjectPublicKeyInfo`.
///
/// Accepts PKCS#8 DER for `P-256`, `P-384`, and `Ed25519`, and SEC1 DER for
/// `P-256` and `P-384`.
///
/// # Security invariant
///
/// Derives the reported [`SubjectPublicKeyInfoDer`] directly from the loaded
/// signing key so [`rustls::sign::CertifiedKey::keys_match`] compares the leaf
/// certificate against the exact key that signs TLS 1.3 handshake messages.
/// Private key material is zeroized on drop and omitted from [`fmt::Debug`].
///
/// # Errors
///
/// Returns [`Error::General`] when the DER document is malformed or encodes an
/// unsupported key algorithm.
pub fn load_private_key(key_der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
    match &key_der {
        PrivateKeyDer::Pkcs8(pkcs8) => {
            let der = pkcs8.secret_pkcs8_der();
            if let Ok(secret) = p256::SecretKey::from_pkcs8_der(der) {
                return Ok(Arc::new(P256Key::from_secret(&secret)));
            }
            if let Ok(secret) = p384::SecretKey::from_pkcs8_der(der) {
                return Ok(Arc::new(P384Key::from_secret(&secret)));
            }
            if let Ok(signing) = ed25519_dalek::SigningKey::from_pkcs8_der(der) {
                return Ok(Arc::new(Ed25519Key::new(signing)));
            }
        }
        PrivateKeyDer::Sec1(sec1) => {
            let der = sec1.secret_sec1_der();
            if let Ok(secret) = p256::SecretKey::from_sec1_der(der) {
                return Ok(Arc::new(P256Key::from_secret(&secret)));
            }
            if let Ok(secret) = p384::SecretKey::from_sec1_der(der) {
                return Ok(Arc::new(P384Key::from_secret(&secret)));
            }
        }
        _ => {}
    }
    Err(Error::General(
        "unsupported or invalid private key: expected PKCS#8 or SEC1 P-256, P-384, or Ed25519"
            .into(),
    ))
}

impl KeyProvider for PureRustKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        load_private_key(key_der)
    }
}

struct P256Key {
    key: Arc<p256::ecdsa::SigningKey>,
    spki: SubjectPublicKeyInfoDer<'static>,
}

impl P256Key {
    fn from_secret(secret: &p256::SecretKey) -> Self {
        let key = p256::ecdsa::SigningKey::from(secret);
        let point = key.verifying_key().to_sec1_point(false);
        let spki = public_key_to_spki(&alg_id::ECDSA_P256, point.as_bytes());
        Self {
            key: Arc::new(key),
            spki,
        }
    }
}

impl fmt::Debug for P256Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("P256Key")
            .field("algorithm", &SignatureAlgorithm::ECDSA)
            .finish()
    }
}

impl SigningKey for P256Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(P256Signer(Arc::clone(&self.key))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki.clone())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

struct P256Signer(Arc<p256::ecdsa::SigningKey>);

impl fmt::Debug for P256Signer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("P256Signer")
            .field("scheme", &SignatureScheme::ECDSA_NISTP256_SHA256)
            .finish()
    }
}

impl Signer for P256Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let sig: p256::ecdsa::DerSignature = self
            .0
            .try_sign(message)
            .map_err(|_| Error::General("ECDSA P-256 signing failed".into()))?;
        Ok(sig.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

struct P384Key {
    key: Arc<p384::ecdsa::SigningKey>,
    spki: SubjectPublicKeyInfoDer<'static>,
}

impl P384Key {
    fn from_secret(secret: &p384::SecretKey) -> Self {
        let key = p384::ecdsa::SigningKey::from(secret);
        let point = key.verifying_key().to_sec1_point(false);
        let spki = public_key_to_spki(&alg_id::ECDSA_P384, point.as_bytes());
        Self {
            key: Arc::new(key),
            spki,
        }
    }
}

impl fmt::Debug for P384Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("P384Key")
            .field("algorithm", &SignatureAlgorithm::ECDSA)
            .finish()
    }
}

impl SigningKey for P384Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP384_SHA384)
            .then(|| Box::new(P384Signer(Arc::clone(&self.key))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki.clone())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

struct P384Signer(Arc<p384::ecdsa::SigningKey>);

impl fmt::Debug for P384Signer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("P384Signer")
            .field("scheme", &SignatureScheme::ECDSA_NISTP384_SHA384)
            .finish()
    }
}

impl Signer for P384Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let sig: p384::ecdsa::DerSignature = self
            .0
            .try_sign(message)
            .map_err(|_| Error::General("ECDSA P-384 signing failed".into()))?;
        Ok(sig.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP384_SHA384
    }
}

struct Ed25519Key {
    key: Arc<ed25519_dalek::SigningKey>,
    spki: SubjectPublicKeyInfoDer<'static>,
}

impl Ed25519Key {
    fn new(key: ed25519_dalek::SigningKey) -> Self {
        let spki = public_key_to_spki(&alg_id::ED25519, key.verifying_key().as_bytes());
        Self {
            key: Arc::new(key),
            spki,
        }
    }
}

impl fmt::Debug for Ed25519Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ed25519Key")
            .field("algorithm", &SignatureAlgorithm::ED25519)
            .finish()
    }
}

impl SigningKey for Ed25519Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(Ed25519Signer(Arc::clone(&self.key))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki.clone())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

struct Ed25519Signer(Arc<ed25519_dalek::SigningKey>);

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ed25519Signer")
            .field("scheme", &SignatureScheme::ED25519)
            .finish()
    }
}

impl Signer for Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::pkcs8::EncodePrivateKey as _;
    use rustls::pki_types::{PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};

    use super::*;

    #[test]
    fn loads_pkcs8_and_sec1_keys_and_reports_exact_spki() {
        let p256_secret = p256::SecretKey::from_slice(&[0x11_u8; 32]).expect("P-256 secret");
        let p256_pkcs8 = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            p256_secret
                .to_pkcs8_der()
                .expect("P-256 PKCS#8")
                .as_bytes()
                .to_vec(),
        ));
        let p256_sec1 = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            p256_secret.to_sec1_der().expect("P-256 SEC1").to_vec(),
        ));

        let k_pkcs8 = load_private_key(p256_pkcs8).expect("P-256 PKCS#8 loads");
        let k_sec1 = load_private_key(p256_sec1).expect("P-256 SEC1 loads");
        assert_eq!(k_pkcs8.algorithm(), SignatureAlgorithm::ECDSA);
        let spki_p256 = k_pkcs8.public_key().expect("P-256 reports SPKI");
        assert_eq!(spki_p256.len(), 91);
        assert_eq!(Some(spki_p256), k_sec1.public_key());
        assert!(k_pkcs8.choose_scheme(&[SignatureScheme::ED25519]).is_none());
        let signer = k_pkcs8
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .expect("P-256 scheme matches");
        assert_eq!(signer.scheme(), SignatureScheme::ECDSA_NISTP256_SHA256);
        assert!(
            !signer
                .sign(b"handshake transcript")
                .expect("sign")
                .is_empty()
        );

        let p384_secret = p384::SecretKey::from_slice(&[0x22_u8; 48]).expect("P-384 secret");
        let p384_pkcs8 = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            p384_secret
                .to_pkcs8_der()
                .expect("P-384 PKCS#8")
                .as_bytes()
                .to_vec(),
        ));
        let p384_sec1 = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            p384_secret.to_sec1_der().expect("P-384 SEC1").to_vec(),
        ));
        let k384_pkcs8 = load_private_key(p384_pkcs8).expect("P-384 PKCS#8 loads");
        let k384_sec1 = load_private_key(p384_sec1).expect("P-384 SEC1 loads");
        let spki_p384 = k384_pkcs8.public_key().expect("P-384 reports SPKI");
        assert_eq!(spki_p384.len(), 120);
        assert_eq!(Some(spki_p384), k384_sec1.public_key());
        let signer384 = k384_pkcs8
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
            .expect("P-384 scheme matches");
        assert!(
            !signer384
                .sign(b"handshake transcript")
                .expect("sign")
                .is_empty()
        );

        let ed_secret = ed25519_dalek::SigningKey::from_bytes(&[0x33_u8; 32]);
        let ed_pkcs8 = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            ed_secret
                .to_pkcs8_der()
                .expect("Ed25519 PKCS#8")
                .as_bytes()
                .to_vec(),
        ));
        let k_ed = load_private_key(ed_pkcs8).expect("Ed25519 loads");
        assert_eq!(k_ed.algorithm(), SignatureAlgorithm::ED25519);
        assert_eq!(k_ed.public_key().expect("Ed25519 reports SPKI").len(), 44);
        let signer_ed = k_ed
            .choose_scheme(&[SignatureScheme::ED25519])
            .expect("Ed25519 scheme matches");
        assert_eq!(
            signer_ed.sign(b"handshake transcript").expect("sign").len(),
            64
        );

        // Unsupported formats (PKCS#1 RSA and garbage PKCS#8) are refused.
        assert!(
            load_private_key(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(vec![0x30]))).is_err()
        );
        assert!(
            load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![0x00]))).is_err()
        );
    }
}
