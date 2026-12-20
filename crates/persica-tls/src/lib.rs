//! TLS 1.3 provider for the Persica server and its test clients.
//!
//! [`provider`] supplies `rustls` with cipher suites, key exchange groups,
//! signature verification, private key loading, and operating system randomness.
//! Use [`classical_provider`] in interoperability tests to exercise peers
//! without hybrid key exchange. Neither provider supports TLS 1.2 or QUIC.
//!
//! This crate forbids `unsafe` Rust in its own code. The workspace dependency
//! checks do not establish that the provider or its dependencies have
//! undergone an independent audit.
//!
//! # Security invariant
//!
//! Every cipher suite in [`DEFAULT_CIPHER_SUITES`] is a TLS 1.3 authenticated
//! encryption suite (`TLS13_AES_128_GCM_SHA256`, `TLS13_AES_256_GCM_SHA384`,
//! and `TLS13_CHACHA20_POLY1305_SHA256`). Every key exchange group restricts
//! negotiation to TLS 1.3, validates peer share bounds before performing
//! Diffie-Hellman or encapsulation work, checks `was_contributory()` on X25519
//! secrets, and zeroizes ephemeral secret buffers on drop. Every loaded signing
//! key (`P-256`, `P-384`, and `Ed25519`) reports its derived
//! `SubjectPublicKeyInfo` so [`rustls::sign::CertifiedKey::keys_match`]
//! enforces certificate-to-key pairing natively.

mod aead;
mod hash;
mod hmac;
mod kx;
mod random;
mod sign;
mod verify;

use rustls::SupportedCipherSuite;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

pub use crate::aead::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
pub use crate::kx::{
    SECP256R1, SECP384R1, SECP384R1_MLKEM1024, SECP384R1_MLKEM1024_GROUP, X25519, X25519_MLKEM768,
    secp384r1_mlkem1024_group,
};
pub use crate::sign::load_private_key;
pub use crate::verify::SUPPORTED_VERIFY_ALGORITHMS;

/// Default TLS 1.3 cipher suites in preference order.
///
/// # Security invariant
///
/// Contains exclusively TLS 1.3 AEAD suites and excludes every TLS 1.2 suite,
/// so no connection configured with this list can negotiate a protocol
/// downgrade.
pub const DEFAULT_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384,
    TLS13_CHACHA20_POLY1305_SHA256,
];

/// Default TLS 1.3 key exchange groups in preference order.
///
/// RFC 10024 hybrid post-quantum groups (`X25519MLKEM768` and
/// `SecP384r1MLKEM1024`) lead the list ahead of classical ECDHE fallback groups
/// (`X25519`, `secp256r1`, and `secp384r1`).
///
/// # Security invariant
///
/// Every group rejects TLS versions other than TLS 1.3 and validates peer key
/// share encoding and contributory properties before deriving shared secrets.
pub const DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    &X25519_MLKEM768,
    &SECP384R1_MLKEM1024,
    &X25519,
    &SECP256R1,
    &SECP384R1,
];

/// Classical TLS 1.3 ECDHE key exchange groups without post-quantum hybrids.
///
/// # Security invariant
///
/// Retains TLS 1.3 exclusivity and contributory validation while offering only
/// classical groups for interoperability tests that verify classical fallback.
pub const CLASSICAL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[&X25519, &SECP256R1, &SECP384R1];

/// Returns the default pure-Rust TLS 1.3 [`CryptoProvider`].
///
/// Offers [`DEFAULT_CIPHER_SUITES`], [`DEFAULT_KX_GROUPS`] (hybrid post-quantum
/// groups ahead of classical fallback), [`SUPPORTED_VERIFY_ALGORITHMS`],
/// operating system randomness via `getrandom`, and native `P-256`, `P-384`,
/// and `Ed25519` private-key loading with `SigningKey::public_key()` pairing.
///
/// # Security invariant
///
/// Offers only TLS 1.3 cipher suites. [`DEFAULT_KX_GROUPS`] places RFC 10024
/// hybrid groups ahead of the classical fallback groups.
#[must_use]
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SUPPORTED_VERIFY_ALGORITHMS,
        secure_random: &random::SECURE_RANDOM,
        key_provider: &sign::KEY_PROVIDER,
    }
}

/// Returns a pure-Rust TLS 1.3 [`CryptoProvider`] offering classical ECDHE
/// key exchange groups only.
///
/// # Security invariant
///
/// Preserves TLS 1.3 exclusivity, signature verification rules, and private-key
/// pairing while omitting hybrid post-quantum groups so tests can verify
/// classical fallback behavior against peers.
#[must_use]
pub fn classical_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: CLASSICAL_KX_GROUPS.to_vec(),
        ..provider()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;
    use std::time::Duration;

    use ed25519_dalek::pkcs8::EncodePrivateKey as _;
    use p256::ecdsa::signature;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
    use x509_cert::builder::profile::BuilderProfile;
    use x509_cert::builder::{Builder as _, CertificateBuilder, Error as BuilderError};
    use x509_cert::der::Encode as _;
    use x509_cert::der::asn1::Ia5String;
    use x509_cert::der::oid::db::rfc5280::ID_KP_SERVER_AUTH;
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
    };
    use x509_cert::ext::{Extension, ToExtension as _};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{
        DynSignatureAlgorithmIdentifier, EncodePublicKey, SignatureBitStringEncoding,
        SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef,
    };
    use x509_cert::time::Validity;

    use super::*;

    struct TestLeafProfile {
        subject: Name,
    }

    impl BuilderProfile for TestLeafProfile {
        fn get_issuer(&self, _subject: &Name) -> Name {
            self.subject.clone()
        }

        fn get_subject(&self) -> Name {
            self.subject.clone()
        }

        fn build_extensions(
            &self,
            _spk: SubjectPublicKeyInfoRef<'_>,
            _issuer_spk: SubjectPublicKeyInfoRef<'_>,
            _tbs: &x509_cert::TbsCertificate,
        ) -> Result<Vec<Extension>, BuilderError> {
            let mut exts = Vec::new();
            let bc = BasicConstraints {
                ca: false,
                path_len_constraint: None,
            };
            exts.push(bc.to_extension(&self.subject, &exts)?);
            let ku = KeyUsage(KeyUsages::DigitalSignature.into());
            exts.push(ku.to_extension(&self.subject, &exts)?);
            let eku = ExtendedKeyUsage(vec![ID_KP_SERVER_AUTH]);
            exts.push(eku.to_extension(&self.subject, &exts)?);
            let san = SubjectAltName(vec![GeneralName::DnsName(
                Ia5String::new("localhost").expect("IA5String"),
            )]);
            exts.push(san.to_extension(&self.subject, &exts)?);
            Ok(exts)
        }
    }

    fn build_test_cert<K, S>(
        signer: &K,
        spki: SubjectPublicKeyInfoOwned,
        serial_num: u32,
    ) -> CertificateDer<'static>
    where
        K: signature::Signer<S> + signature::KeypairRef + DynSignatureAlgorithmIdentifier,
        K::VerifyingKey: EncodePublicKey,
        S: SignatureBitStringEncoding,
    {
        let subject: Name = "CN=localhost".parse().expect("DN");
        let serial = SerialNumber::from(serial_num);
        let validity = Validity::from_now(Duration::from_secs(3600)).expect("validity");
        let cert = CertificateBuilder::new(TestLeafProfile { subject }, serial, validity, spki)
            .expect("cert builder")
            .build::<_, S>(signer)
            .expect("sign test cert");
        CertificateDer::from(cert.to_der().expect("cert DER"))
    }

    fn mint_self_signed_p256() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut scalar = [0_u8; 32];
        getrandom::fill(&mut scalar).expect("entropy");
        let secret = p256::SecretKey::from_slice(&scalar).expect("valid P-256 scalar");
        let signing = p256::ecdsa::SigningKey::from(&secret);
        let key_der = secret.to_pkcs8_der().expect("PKCS#8 DER");
        let spki = SubjectPublicKeyInfoOwned::from_key(signing.verifying_key()).expect("SPKI");
        let cert = build_test_cert::<_, p256::ecdsa::DerSignature>(&signing, spki, 1);
        (
            cert,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.as_bytes().to_vec())),
        )
    }

    fn mint_self_signed_p384() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut scalar = [0_u8; 48];
        getrandom::fill(&mut scalar).expect("entropy");
        let secret = p384::SecretKey::from_slice(&scalar).expect("valid P-384 scalar");
        let signing = p384::ecdsa::SigningKey::from(&secret);
        let key_der = secret.to_pkcs8_der().expect("PKCS#8 DER");
        let spki = SubjectPublicKeyInfoOwned::from_key(signing.verifying_key()).expect("SPKI");
        let cert = build_test_cert::<_, p384::ecdsa::DerSignature>(&signing, spki, 2);
        (
            cert,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.as_bytes().to_vec())),
        )
    }

    fn mint_self_signed_ed25519() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut seed = [0_u8; 32];
        getrandom::fill(&mut seed).expect("entropy");
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let key_der = signing.to_pkcs8_der().expect("PKCS#8 DER");
        let spki = SubjectPublicKeyInfoOwned::from_key(&signing.verifying_key()).expect("SPKI");
        let cert = build_test_cert::<_, ed25519_dalek::Signature>(&signing, spki, 3);
        (
            cert,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.as_bytes().to_vec())),
        )
    }

    fn run_handshake_and_exchange(
        client_provider: CryptoProvider,
        server_provider: CryptoProvider,
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        expected_suite: SupportedCipherSuite,
        expected_group: rustls::NamedGroup,
    ) {
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).expect("add self-signed root");

        let client_cfg = ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("client TLS 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();

        let server_cfg = ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("server TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server single cert");

        let mut client = ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from("localhost").expect("server name"),
        )
        .expect("client connection");
        let mut server = ServerConnection::new(Arc::new(server_cfg)).expect("server connection");

        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            c2s.clear();
            while client.wants_write() {
                client.write_tls(&mut c2s).expect("client write_tls");
            }
            if !c2s.is_empty() {
                let mut cursor = c2s.as_slice();
                server.read_tls(&mut cursor).expect("server read_tls");
                server.process_new_packets().expect("server process");
            }

            s2c.clear();
            while server.wants_write() {
                server.write_tls(&mut s2c).expect("server write_tls");
            }
            if !s2c.is_empty() {
                let mut cursor = s2c.as_slice();
                client.read_tls(&mut cursor).expect("client read_tls");
                client.process_new_packets().expect("client process");
            }
        }

        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(client.negotiated_cipher_suite(), Some(expected_suite));
        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(expected_group)
        );

        let message = b"pure-rust tls 1.3 application payload";
        client.writer().write_all(message).expect("client write");
        c2s.clear();
        client.write_tls(&mut c2s).expect("client flush");
        let mut cursor = c2s.as_slice();
        server.read_tls(&mut cursor).expect("server read app");
        server.process_new_packets().expect("server decrypt app");
        let mut received = vec![0_u8; message.len()];
        server.reader().read_exact(&mut received).expect("read app");
        assert_eq!(received.as_slice(), message);

        let reply = b"acknowledged over tls 1.3";
        server.writer().write_all(reply).expect("server write");
        s2c.clear();
        server.write_tls(&mut s2c).expect("server flush");
        let mut cursor = s2c.as_slice();
        client.read_tls(&mut cursor).expect("client read app");
        client.process_new_packets().expect("client decrypt app");
        let mut got_reply = vec![0_u8; reply.len()];
        client
            .reader()
            .read_exact(&mut got_reply)
            .expect("read reply");
        assert_eq!(got_reply.as_slice(), reply);
    }

    #[test]
    fn live_tls13_handshakes_succeed_across_all_three_cipher_suites_and_key_types() {
        let key_cases = [
            mint_self_signed_p256(),
            mint_self_signed_p384(),
            mint_self_signed_ed25519(),
        ];

        for (suite_idx, &suite) in DEFAULT_CIPHER_SUITES.iter().enumerate() {
            let (cert, key) = &key_cases[suite_idx];
            let mut client_provider = provider();
            client_provider.cipher_suites = vec![suite];
            run_handshake_and_exchange(
                client_provider,
                provider(),
                cert.clone(),
                key.clone_key(),
                suite,
                rustls::NamedGroup::X25519MLKEM768,
            );
        }

        // Verify every classical and hybrid KX group completes a full handshake.
        let (cert, key) = &key_cases[0];
        for &group in DEFAULT_KX_GROUPS {
            let mut client_provider = provider();
            client_provider.kx_groups = vec![group];
            run_handshake_and_exchange(
                client_provider,
                provider(),
                cert.clone(),
                key.clone_key(),
                TLS13_AES_128_GCM_SHA256,
                group.name(),
            );
        }
    }

    #[test]
    fn certified_key_from_der_enforces_matching_and_refuses_mismatched_pairs() {
        let (p256_cert, p256_key) = mint_self_signed_p256();
        let (p384_cert, p384_key) = mint_self_signed_p384();
        let (ed_cert, ed_key) = mint_self_signed_ed25519();
        let prov = provider();

        for (cert, key) in [
            (&p256_cert, &p256_key),
            (&p384_cert, &p384_key),
            (&ed_cert, &ed_key),
        ] {
            let certified =
                rustls::sign::CertifiedKey::from_der(vec![cert.clone()], key.clone_key(), &prov)
                    .expect("matching pair loads");
            assert!(
                certified.keys_match().is_ok(),
                "native SigningKey::public_key() confirms key match"
            );
        }

        for (cert, wrong_key) in [
            (&p256_cert, &p384_key),
            (&p384_cert, &ed_key),
            (&ed_cert, &p256_key),
        ] {
            let err = rustls::sign::CertifiedKey::from_der(
                vec![cert.clone()],
                wrong_key.clone_key(),
                &prov,
            )
            .expect_err("mismatched certificate and key must fail");
            assert!(
                matches!(
                    err,
                    rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)
                ),
                "expected KeyMismatch, got {err:?}"
            );
        }
    }
}
