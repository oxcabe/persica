//! Pure-Rust self-signed `P-256`, `P-384`, and `Ed25519` loopback
//! certificate minters for tests.
//!
//! Mints loopback certificates (`CN=localhost`, SAN `DNS:localhost` and
//! `IP:127.0.0.1`) with caller-selected RFC 3339 validity bounds so TLS
//! lifecycle, rotation, expiration, and clock-skew tests run without external
//! tools or C libraries.
//!
//! # Security Invariant
//!
//! Every generated certificate is self-signed for loopback testing only and
//! carries `basicConstraints: CA:FALSE` and `extendedKeyUsage: serverAuth`.

use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr as _;

use ed25519_dalek::{Signature as Ed25519Signature, SigningKey as Ed25519SigningKey};
use p256::ecdsa::signature;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::{EncodePrivateKey as _, LineEnding};
use x509_cert::TbsCertificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder as _, CertificateBuilder, Error as BuilderError};
use x509_cert::der::asn1::{Ia5String, ObjectIdentifier};
use x509_cert::der::oid::db::rfc5280::{ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH};
use x509_cert::der::{Encode as _, EncodePem as _};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{
    DynSignatureAlgorithmIdentifier, EncodePublicKey, SignatureBitStringEncoding,
    SubjectPublicKeyInfo, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef,
};
use x509_cert::time::{Time, Validity};

/// One minted X.509 certificate paired with its raw DER bytes and unencrypted
/// PKCS#8 PEM private key.
///
/// # Security invariant
///
/// Generated exclusively for local loopback and mutual TLS test harnesses.
/// Exposes [`MintedCertificate::thumbprint`] derived over the exact DER octets
/// via [`carozo::CertThumbprint::from_der`].
#[derive(Clone, Debug)]
pub struct MintedCertificate {
    cert_pem: String,
    key_pem: String,
    cert_der: Vec<u8>,
}

impl MintedCertificate {
    /// Returns the PEM-encoded X.509 certificate.
    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Returns the unencrypted PKCS#8 PEM private key.
    #[must_use]
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    /// Returns the raw DER-encoded X.509 certificate bytes.
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Computes the RFC 8705 section 3.1 `x5t#S256` SHA-256 certificate
    /// thumbprint over the exact DER octets.
    #[must_use]
    pub fn thumbprint(&self) -> carozo::CertThumbprint {
        carozo::CertThumbprint::from_der(&self.cert_der)
    }
}

/// Ephemeral ECDSA P-256 test certificate authority for minting CA-chained
/// server certificates, PKI mutual TLS client certificates, and SPIFFE
/// X.509-SVID leaf certificates.
///
/// # Security invariant
///
/// The private signing key remains private to this struct and exists solely
/// for local test fixtures. Every issued CA certificate carries
/// `basicConstraints: CA:TRUE, pathlen:0` and `keyUsage: keyCertSign, cRLSign`.
pub struct MintedCa {
    cert_pem: String,
    cert_der: Vec<u8>,
    subject: Name,
    signing_key: SigningKey,
}

impl MintedCa {
    /// Generates a fresh self-signed P-256 test certificate authority valid
    /// across `[not_before_rfc3339, not_after_rfc3339]`.
    ///
    /// # Error Conditions
    ///
    /// Returns an error string when entropy generation fails, `subject_dn` is
    /// not a valid RFC 4514 name, either timestamp is not valid RFC 3339, or
    /// X.509 encoding fails.
    pub fn generate(
        subject_dn: &str,
        not_before_rfc3339: &str,
        not_after_rfc3339: &str,
    ) -> Result<MintedCa, String> {
        let signing_key = generate_key()?;
        let public_key = SubjectPublicKeyInfo::from_key(signing_key.verifying_key())
            .map_err(|e| e.to_string())?;
        let subject = Name::from_str(subject_dn).map_err(|e| e.to_string())?;
        let validity = parse_validity(not_before_rfc3339, not_after_rfc3339)?;
        let serial = random_serial()?;
        let profile = CaProfile {
            subject: subject.clone(),
        };
        let certificate = CertificateBuilder::new(profile, serial, validity, public_key)
            .map_err(|e| e.to_string())?
            .build::<_, DerSignature>(&signing_key)
            .map_err(|e| e.to_string())?;
        let cert_der = certificate.to_der().map_err(|e| e.to_string())?;
        let cert_pem = certificate
            .to_pem(LineEnding::LF)
            .map_err(|e| e.to_string())?;
        Ok(MintedCa {
            cert_pem,
            cert_der,
            subject,
            signing_key,
        })
    }

    /// Returns the PEM-encoded CA trust anchor certificate.
    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Returns the DER-encoded CA trust anchor certificate bytes.
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Issues a P-256 server leaf certificate signed by this CA with
    /// `extendedKeyUsage: serverAuth` and the requested DNS and IP SANs.
    ///
    /// # Error Conditions
    ///
    /// Returns an error string when key generation, DN or SAN encoding,
    /// validity parsing, or X.509 signing fails.
    pub fn sign_server_cert(
        &self,
        subject_dn: &str,
        dns_names: &[&str],
        ip_addrs: &[IpAddr],
        not_before_rfc3339: &str,
        not_after_rfc3339: &str,
    ) -> Result<MintedCertificate, String> {
        let mut sans = Vec::with_capacity(dns_names.len() + ip_addrs.len());
        for dns in dns_names {
            sans.push(GeneralName::DnsName(
                Ia5String::new(dns).map_err(|e| e.to_string())?,
            ));
        }
        for &ip in ip_addrs {
            sans.push(GeneralName::from(ip));
        }
        self.sign_leaf_cert(
            subject_dn,
            ID_KP_SERVER_AUTH,
            sans,
            not_before_rfc3339,
            not_after_rfc3339,
        )
    }

    /// Issues a P-256 mutual TLS client leaf certificate signed by this CA
    /// with `extendedKeyUsage: clientAuth` and the requested SAN entries
    /// (including SPIFFE `spiffe://` URI SANs).
    ///
    /// # Error Conditions
    ///
    /// Returns an error string when key generation, DN or SAN encoding,
    /// validity parsing, or X.509 signing fails.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_client_cert(
        &self,
        subject_dn: &str,
        san_dns: &[&str],
        san_uri: &[&str],
        san_email: &[&str],
        san_ip: &[IpAddr],
        not_before_rfc3339: &str,
        not_after_rfc3339: &str,
    ) -> Result<MintedCertificate, String> {
        let mut sans =
            Vec::with_capacity(san_dns.len() + san_uri.len() + san_email.len() + san_ip.len());
        for dns in san_dns {
            sans.push(GeneralName::DnsName(
                Ia5String::new(dns).map_err(|e| e.to_string())?,
            ));
        }
        for uri in san_uri {
            sans.push(GeneralName::UniformResourceIdentifier(
                Ia5String::new(uri).map_err(|e| e.to_string())?,
            ));
        }
        for email in san_email {
            sans.push(GeneralName::Rfc822Name(
                Ia5String::new(email).map_err(|e| e.to_string())?,
            ));
        }
        for &ip in san_ip {
            sans.push(GeneralName::from(ip));
        }
        self.sign_leaf_cert(
            subject_dn,
            ID_KP_CLIENT_AUTH,
            sans,
            not_before_rfc3339,
            not_after_rfc3339,
        )
    }

    fn sign_leaf_cert(
        &self,
        subject_dn: &str,
        eku: ObjectIdentifier,
        sans: Vec<GeneralName>,
        not_before_rfc3339: &str,
        not_after_rfc3339: &str,
    ) -> Result<MintedCertificate, String> {
        let leaf_key = generate_key()?;
        let public_key =
            SubjectPublicKeyInfo::from_key(leaf_key.verifying_key()).map_err(|e| e.to_string())?;
        let subject = Name::from_str(subject_dn).map_err(|e| e.to_string())?;
        let validity = parse_validity(not_before_rfc3339, not_after_rfc3339)?;
        let serial = random_serial()?;
        let profile = IssuedLeafProfile {
            issuer: self.subject.clone(),
            subject,
            eku,
            sans,
        };
        let certificate = CertificateBuilder::new(profile, serial, validity, public_key)
            .map_err(|e| e.to_string())?
            .build::<_, DerSignature>(&self.signing_key)
            .map_err(|e| e.to_string())?;
        let cert_der = certificate.to_der().map_err(|e| e.to_string())?;
        let cert_pem = certificate
            .to_pem(LineEnding::LF)
            .map_err(|e| e.to_string())?;
        let key_pem = leaf_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| e.to_string())?
            .as_str()
            .to_owned();
        Ok(MintedCertificate {
            cert_pem,
            key_pem,
            cert_der,
        })
    }
}

/// Mints a self-signed P-256 mutual TLS client certificate carrying
/// `extendedKeyUsage: clientAuth` and optional URI SANs for RFC 8705 section
/// 2.2 `self_signed_tls_client_auth` tests.
///
/// # Error Conditions
///
/// Returns an error string when entropy generation fails, `subject_dn` or any
/// URI SAN is malformed, timestamps are invalid RFC 3339, or encoding fails.
pub fn mint_self_signed_client_cert(
    subject_dn: &str,
    san_uri: &[&str],
    not_before_rfc3339: &str,
    not_after_rfc3339: &str,
) -> Result<MintedCertificate, String> {
    let key = generate_key()?;
    let public_key =
        SubjectPublicKeyInfo::from_key(key.verifying_key()).map_err(|e| e.to_string())?;
    let subject = Name::from_str(subject_dn).map_err(|e| e.to_string())?;
    let validity = parse_validity(not_before_rfc3339, not_after_rfc3339)?;
    let serial = random_serial()?;
    let mut sans = Vec::with_capacity(san_uri.len());
    for uri in san_uri {
        sans.push(GeneralName::UniformResourceIdentifier(
            Ia5String::new(uri).map_err(|e| e.to_string())?,
        ));
    }
    let profile = IssuedLeafProfile {
        issuer: subject.clone(),
        subject,
        eku: ID_KP_CLIENT_AUTH,
        sans,
    };
    let certificate = CertificateBuilder::new(profile, serial, validity, public_key)
        .map_err(|e| e.to_string())?
        .build::<_, DerSignature>(&key)
        .map_err(|e| e.to_string())?;
    let cert_der = certificate.to_der().map_err(|e| e.to_string())?;
    let cert_pem = certificate
        .to_pem(LineEnding::LF)
        .map_err(|e| e.to_string())?;
    let key_pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| e.to_string())?
        .as_str()
        .to_owned();
    Ok(MintedCertificate {
        cert_pem,
        key_pem,
        cert_der,
    })
}

/// Mints a fresh self-signed loopback ECDSA P-256 certificate and PKCS#8 PEM
/// private key valid across `[not_before_rfc3339, not_after_rfc3339]`.
///
/// # Error Conditions
///
/// Returns an error string when entropy generation fails, either timestamp is
/// not valid RFC 3339, or X.509 encoding fails.
pub fn mint_p256_certificate(
    not_before_rfc3339: &str,
    not_after_rfc3339: &str,
) -> Result<(String, String), String> {
    let key = generate_key()?;
    let public_key =
        SubjectPublicKeyInfo::from_key(key.verifying_key()).map_err(|e| e.to_string())?;
    let cert_pem = build_loopback_cert::<_, DerSignature>(
        &key,
        public_key,
        not_before_rfc3339,
        not_after_rfc3339,
    )?;
    let key_pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| e.to_string())?
        .as_str()
        .to_owned();
    Ok((cert_pem, key_pem))
}

/// Mints a fresh self-signed loopback ECDSA P-384 certificate and PKCS#8 PEM
/// private key valid across `[not_before_rfc3339, not_after_rfc3339]`.
///
/// # Error Conditions
///
/// Returns an error string when entropy generation fails, either timestamp is
/// not valid RFC 3339, or X.509 encoding fails.
pub fn mint_p384_certificate(
    not_before_rfc3339: &str,
    not_after_rfc3339: &str,
) -> Result<(String, String), String> {
    let key = generate_p384_key()?;
    let public_key =
        SubjectPublicKeyInfo::from_key(key.verifying_key()).map_err(|e| e.to_string())?;
    let cert_pem = build_loopback_cert::<_, p384::ecdsa::DerSignature>(
        &key,
        public_key,
        not_before_rfc3339,
        not_after_rfc3339,
    )?;
    let key_pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| e.to_string())?
        .as_str()
        .to_owned();
    Ok((cert_pem, key_pem))
}

/// Mints a fresh self-signed loopback `Ed25519` certificate and PKCS#8 PEM
/// private key valid across `[not_before_rfc3339, not_after_rfc3339]`.
///
/// # Error Conditions
///
/// Returns an error string when entropy generation fails, either timestamp is
/// not valid RFC 3339, or X.509 encoding fails.
pub fn mint_ed25519_certificate(
    not_before_rfc3339: &str,
    not_after_rfc3339: &str,
) -> Result<(String, String), String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
    let key = Ed25519SigningKey::from_bytes(&seed);
    let public_key = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|e| e.to_string())?;
    let spki =
        SubjectPublicKeyInfoOwned::try_from(public_key.as_bytes()).map_err(|e| e.to_string())?;
    let cert_pem = build_loopback_cert::<_, Ed25519Signature>(
        &key,
        spki,
        not_before_rfc3339,
        not_after_rfc3339,
    )?;
    let key_pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| e.to_string())?
        .as_str()
        .to_owned();
    Ok((cert_pem, key_pem))
}

fn build_loopback_cert<K, S>(
    signer: &K,
    public_key: SubjectPublicKeyInfoOwned,
    not_before_rfc3339: &str,
    not_after_rfc3339: &str,
) -> Result<String, String>
where
    K: signature::Signer<S> + signature::KeypairRef + DynSignatureAlgorithmIdentifier,
    K::VerifyingKey: EncodePublicKey,
    S: SignatureBitStringEncoding,
{
    let subject = Name::from_str("CN=localhost").map_err(|e| e.to_string())?;
    let validity = Validity::new(
        Time::from_str(not_before_rfc3339).map_err(|e| e.to_string())?,
        Time::from_str(not_after_rfc3339).map_err(|e| e.to_string())?,
    );
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|e| e.to_string())?;
    // Ensure positive DER INTEGER without excessive sign padding issues.
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    let serial = SerialNumber::new(&serial).map_err(|e| e.to_string())?;
    let profile = LocalhostProfile { subject };
    let certificate = CertificateBuilder::new(profile, serial, validity, public_key)
        .map_err(|e| e.to_string())?
        .build::<_, S>(signer)
        .map_err(|e| e.to_string())?;
    certificate
        .to_pem(LineEnding::LF)
        .map_err(|e| e.to_string())
}

fn generate_key() -> Result<SigningKey, String> {
    loop {
        let mut scalar = [0u8; 32];
        getrandom::fill(&mut scalar).map_err(|e| e.to_string())?;
        if let Ok(key) = SigningKey::from_slice(&scalar) {
            return Ok(key);
        }
    }
}

fn generate_p384_key() -> Result<p384::ecdsa::SigningKey, String> {
    loop {
        let mut scalar = [0u8; 48];
        getrandom::fill(&mut scalar).map_err(|e| e.to_string())?;
        if let Ok(key) = p384::ecdsa::SigningKey::from_slice(&scalar) {
            return Ok(key);
        }
    }
}

fn add<E>(extensions: &mut Vec<Extension>, subject: &Name, extension: E) -> Result<(), BuilderError>
where
    E: ToExtension<Error = x509_cert::der::Error>,
{
    let encoded = extension.to_extension(subject, extensions)?;
    extensions.push(encoded);
    Ok(())
}

struct LocalhostProfile {
    subject: Name,
}

impl BuilderProfile for LocalhostProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _subject_public_key: SubjectPublicKeyInfoRef<'_>,
        _issuer_public_key: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, BuilderError> {
        let mut extensions = Vec::new();
        add(
            &mut extensions,
            tbs.subject(),
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        )?;
        add(
            &mut extensions,
            tbs.subject(),
            &KeyUsage(KeyUsages::DigitalSignature.into()),
        )?;
        add(
            &mut extensions,
            tbs.subject(),
            &ExtendedKeyUsage(vec![ID_KP_SERVER_AUTH]),
        )?;
        add(
            &mut extensions,
            tbs.subject(),
            &SubjectAltName(vec![
                GeneralName::DnsName(Ia5String::new("localhost")?),
                GeneralName::from(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ]),
        )?;
        Ok(extensions)
    }
}

fn parse_validity(not_before_rfc3339: &str, not_after_rfc3339: &str) -> Result<Validity, String> {
    Ok(Validity::new(
        Time::from_str(not_before_rfc3339).map_err(|e| e.to_string())?,
        Time::from_str(not_after_rfc3339).map_err(|e| e.to_string())?,
    ))
}

fn random_serial() -> Result<SerialNumber, String> {
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|e| e.to_string())?;
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    SerialNumber::new(&serial).map_err(|e| e.to_string())
}

struct CaProfile {
    subject: Name,
}

impl BuilderProfile for CaProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _subject_public_key: SubjectPublicKeyInfoRef<'_>,
        _issuer_public_key: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, BuilderError> {
        let mut extensions = Vec::new();
        add(
            &mut extensions,
            tbs.subject(),
            &BasicConstraints {
                ca: true,
                path_len_constraint: Some(0),
            },
        )?;
        add(
            &mut extensions,
            tbs.subject(),
            &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
        )?;
        Ok(extensions)
    }
}

struct IssuedLeafProfile {
    issuer: Name,
    subject: Name,
    eku: ObjectIdentifier,
    sans: Vec<GeneralName>,
}

impl BuilderProfile for IssuedLeafProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _subject_public_key: SubjectPublicKeyInfoRef<'_>,
        _issuer_public_key: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, BuilderError> {
        let mut extensions = Vec::new();
        add(
            &mut extensions,
            tbs.subject(),
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        )?;
        add(
            &mut extensions,
            tbs.subject(),
            &KeyUsage(KeyUsages::DigitalSignature.into()),
        )?;
        add(
            &mut extensions,
            tbs.subject(),
            &ExtendedKeyUsage(vec![self.eku]),
        )?;
        if !self.sans.is_empty() {
            add(
                &mut extensions,
                tbs.subject(),
                &SubjectAltName(self.sans.clone()),
            )?;
        }
        Ok(extensions)
    }
}

#[cfg(test)]
mod tests {
    use x509_cert::Certificate;
    use x509_cert::der::DecodePem as _;

    use super::*;

    #[test]
    fn minted_ca_issues_valid_spiffe_and_self_signed_client_certs() {
        let ca = MintedCa::generate(
            "CN=prod-spiffe-ca",
            "2026-01-01T00:00:00Z",
            "2036-01-01T00:00:00Z",
        )
        .expect("CA mints");
        let svid = ca
            .sign_client_cert(
                "CN=payments-workload",
                &[],
                &["spiffe://prod.example/ns/payments/sa/checkout"],
                &[],
                &[],
                "2026-01-01T00:00:00Z",
                "2036-01-01T00:00:00Z",
            )
            .expect("SPIFFE leaf mints");
        let parsed = Certificate::from_pem(svid.cert_pem().as_bytes()).expect("leaf parses");
        let (_, san) = parsed
            .tbs_certificate()
            .get_extension::<SubjectAltName>()
            .expect("SAN decodes")
            .expect("SAN present");
        assert!(san.0.iter().any(|entry| matches!(
            entry,
            GeneralName::UniformResourceIdentifier(uri)
                if uri.as_str() == "spiffe://prod.example/ns/payments/sa/checkout"
        )));
        let (_, eku) = parsed
            .tbs_certificate()
            .get_extension::<ExtendedKeyUsage>()
            .expect("EKU decodes")
            .expect("EKU present");
        assert_eq!(eku.0, vec![ID_KP_CLIENT_AUTH]);
        assert_eq!(
            svid.thumbprint().encode().len(),
            carozo::CERT_THUMBPRINT_ENCODED_LEN
        );

        let self_signed = mint_self_signed_client_cert(
            "CN=pinned-workload",
            &[],
            "2026-01-01T00:00:00Z",
            "2036-01-01T00:00:00Z",
        )
        .expect("self-signed client cert mints");
        let ss_parsed =
            Certificate::from_pem(self_signed.cert_pem().as_bytes()).expect("self-signed parses");
        assert_eq!(
            ss_parsed.tbs_certificate().issuer(),
            ss_parsed.tbs_certificate().subject()
        );
    }

    #[test]
    fn minted_ca_server_and_client_certs_complete_rustls_mtls_handshake() {
        use std::sync::Arc;

        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use rustls::server::WebPkiClientVerifier;
        use rustls::{
            ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
        };

        let server_ca = MintedCa::generate(
            "CN=test-server-ca",
            "2026-01-01T00:00:00Z",
            "2036-01-01T00:00:00Z",
        )
        .expect("server CA");
        let server_leaf = server_ca
            .sign_server_cert(
                "CN=127.0.0.1",
                &["localhost"],
                &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                "2026-01-01T00:00:00Z",
                "2036-01-01T00:00:00Z",
            )
            .expect("server leaf");
        let client_ca = MintedCa::generate(
            "CN=test-client-ca",
            "2026-01-01T00:00:00Z",
            "2036-01-01T00:00:00Z",
        )
        .expect("client CA");
        let client_leaf = client_ca
            .sign_client_cert(
                "CN=workload-1",
                &["workload-1.example.test"],
                &["spiffe://prod.example/ns/payments/sa/checkout"],
                &[],
                &[],
                "2026-01-01T00:00:00Z",
                "2036-01-01T00:00:00Z",
            )
            .expect("client leaf");

        let mut server_roots = RootCertStore::empty();
        server_roots
            .add(CertificateDer::from(server_ca.cert_der().to_vec()))
            .expect("add server CA");
        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(CertificateDer::from(client_ca.cert_der().to_vec()))
            .expect("add client CA");

        let provider = Arc::new(persica_tls::provider());
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::clone(&provider),
        )
        .build()
        .expect("client verifier");

        let server_key =
            PrivateKeyDer::from_pem_slice(server_leaf.key_pem().as_bytes()).expect("server key");
        let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![CertificateDer::from(server_leaf.cert_der().to_vec())],
                server_key,
            )
            .expect("server config");

        let client_key =
            PrivateKeyDer::from_pem_slice(client_leaf.key_pem().as_bytes()).expect("client key");
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(server_roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(client_leaf.cert_der().to_vec())],
                client_key,
            )
            .expect("client config");

        let mut client = ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from("127.0.0.1").expect("IP server name"),
        )
        .expect("client conn");
        let mut server = ServerConnection::new(Arc::new(server_cfg)).expect("server conn");

        let mut buf = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            buf.clear();
            while client.wants_write() {
                client.write_tls(&mut buf).expect("client write");
            }
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                server.read_tls(&mut slice).expect("server read");
                server.process_new_packets().expect("server process");
            }
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).expect("server write");
            }
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                client.read_tls(&mut slice).expect("client read");
                client.process_new_packets().expect("client process");
            }
        }
        assert!(server.peer_certificates().is_some_and(|c| c.len() == 1));
    }
}
