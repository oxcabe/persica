//! The development certificate and key that the repository commits.
//!
//! The pair is what a development listener presents and what the evidence
//! scripts trust. The certificate is regenerated only by
//! `mint-development-certificate`, so a test that reads the committed files
//! states the contract that the generator must satisfy and that the server
//! slice relies on.
//!
//! # Security invariant
//!
//! The tests read the two files as compile-time strings, so a missing fixture
//! fails the build rather than a run. They assert the fixed validity, the
//! asserted names, and the identity of the key, so a certificate that a later
//! run minted for another name or another key fails here before a listener
//! serves it. No test compares the file bytes, because the serial number comes
//! from the entropy source and differs on every run.

use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr as _;

use p256::ecdsa::SigningKey;
use p256::pkcs8::DecodePrivateKey as _;
use x509_cert::Certificate;
use x509_cert::der::DecodePem as _;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::oid::db::rfc5912::{ECDSA_WITH_SHA_256, ID_EC_PUBLIC_KEY, SECP_256_R_1};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::Name;

/// The committed certificate, read at compile time.
const CERTIFICATE_PEM: &str = include_str!("../../../fixtures/tls/dev-certificate.pem");

/// The committed key, read at compile time.
const KEY_PEM: &str = include_str!("../../../fixtures/tls/dev-key.pem");

/// The first instant of the validity, as the generator fixes it.
const NOT_BEFORE: &str = "2026-11-01T00:00:00Z";

/// The last instant of the validity, as the generator fixes it.
const NOT_AFTER: &str = "2036-11-01T00:00:00Z";

#[test]
fn the_committed_certificate_parses_and_states_its_identity() {
    let certificate = Certificate::from_pem(CERTIFICATE_PEM.as_bytes())
        .expect("the committed certificate parses");
    let tbs = certificate.tbs_certificate();
    let localhost = Name::from_str("CN=localhost").expect("the name parses");

    assert_eq!(
        tbs.version(),
        x509_cert::Version::V3,
        "the certificate is a version 3 certificate"
    );
    assert_eq!(*tbs.subject(), localhost, "the subject is CN=localhost");
    assert_eq!(*tbs.issuer(), localhost, "the certificate is self-signed");
    assert_eq!(
        tbs.validity().not_before.to_date_time().to_string(),
        NOT_BEFORE,
        "the validity starts at the fixed instant"
    );
    assert_eq!(
        tbs.validity().not_after.to_date_time().to_string(),
        NOT_AFTER,
        "the validity ends at the fixed instant"
    );
    assert_eq!(
        certificate.signature_algorithm().oid,
        ECDSA_WITH_SHA_256,
        "the certificate carries an ECDSA P-256 signature"
    );
}

#[test]
fn the_committed_certificate_asserts_the_names_that_the_listener_serves() {
    let certificate = Certificate::from_pem(CERTIFICATE_PEM.as_bytes())
        .expect("the committed certificate parses");
    let (critical, names) = certificate
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .expect("the subject alternative name parses")
        .expect("the certificate carries a subject alternative name");

    assert!(
        !critical,
        "the subject alternative name is not critical, because the subject is not empty"
    );
    assert!(
        names.0.iter().any(|name| matches!(
            name,
            GeneralName::DnsName(value) if value.as_str() == "localhost"
        )),
        "the certificate asserts DNS:localhost"
    );
    assert!(
        names
            .0
            .contains(&GeneralName::from(IpAddr::V4(Ipv4Addr::LOCALHOST))),
        "the certificate asserts IP:127.0.0.1"
    );
}

#[test]
fn the_committed_key_is_a_pkcs8_p256_document() {
    assert!(
        KEY_PEM.starts_with("-----BEGIN PRIVATE KEY-----"),
        "the key is an unencrypted PKCS#8 document"
    );
    let key = SigningKey::from_pkcs8_pem(KEY_PEM)
        .expect("the committed key parses as a PKCS#8 P-256 private key");
    let certificate = Certificate::from_pem(CERTIFICATE_PEM.as_bytes())
        .expect("the committed certificate parses");
    let spki = certificate.tbs_certificate().subject_public_key_info();

    assert_eq!(
        spki.algorithm.oid, ID_EC_PUBLIC_KEY,
        "the certificate carries an elliptic curve public key"
    );
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .expect("the algorithm names a curve")
        .clone()
        .decode_as::<ObjectIdentifier>()
        .expect("the curve parameter is an object identifier");
    assert_eq!(curve, SECP_256_R_1, "the certificate names the P-256 curve");
    assert_eq!(
        spki.subject_public_key.raw_bytes(),
        key.verifying_key().to_sec1_point(false).as_bytes(),
        "the certificate certifies the public key of the committed key"
    );
}
