//! Pure-Rust RFC 8705 mutual TLS client certificate verification, X.509 SAN
//! extraction, and per-trust-domain SPIFFE CA bundle isolation.
//!
//! # Security Invariant
//!
//! Every mutual TLS handshake enforces TLS 1.3 `CertificateVerify`
//! proof-of-possession using [`persica_tls::SUPPORTED_VERIFY_ALGORITHMS`], caps
//! leaf certificates at 16 KiB and chains at 5 certificates, rejects CA
//! certificates as leaves (`BasicConstraints.ca == true`), enforces temporal
//! validity `[notBefore, notAfter)`, and requires `id-kp-clientAuth` whenever
//! Extended Key Usage is present. SPIFFE workload identifiers
//! (`spiffe://<domain>/...`) verify strictly against the CA bundle registered
//! for `<domain>` so a compromised trust domain cannot forge identities in
//! another trust domain.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use carozo::{
    CertThumbprint, CertTrust, GeneralPkiAttrs, PresentedClientCert, SpiffeId, Timestamp,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::verify_tls13_signature;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};
use tokio_rustls::TlsAcceptor;
use x509_cert::Certificate;
use x509_cert::der::Decode as _;
use x509_cert::der::oid::db::rfc5280::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_EXT_KEY_USAGE, ID_CE_SUBJECT_ALT_NAME, ID_KP_CLIENT_AUTH,
};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, SubjectAltName};
use x509_cert::time::Time;

use crate::config::MtlsConfig;
use crate::tls::{Tls, crypto_provider};

/// Maximum accepted PEM byte length for one CA trust bundle file (1 MiB).
pub const MAX_CA_BUNDLE_BYTES: usize = 1_048_576;

/// Maximum accepted DER byte length of one client leaf X.509 certificate
/// (16 KiB).
pub const MAX_CLIENT_CERT_DER_BYTES: usize = 16_384;

/// Maximum accepted certificate count in a client chain (leaf plus
/// intermediates).
pub const MAX_CLIENT_CERT_CHAIN_LEN: usize = 5;

/// Maximum number of X.509 extensions inspected on one client leaf
/// certificate.
const MAX_EXTENSIONS: usize = 64;

/// Maximum number of Subject Alternative Name entries extracted from one
/// client leaf certificate.
const MAX_SAN_ENTRIES: usize = 64;

/// Reason a presented X.509 client certificate was rejected by
/// [`extract_presented_client_cert`].
///
/// # Security Invariant
///
/// Carries zero certificate bytes or attacker-supplied subject text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MtlsCertError {
    /// The DER buffer is empty or exceeds [`MAX_CLIENT_CERT_DER_BYTES`].
    SizeOutOfBounds,
    /// The DER bytes failed X.509 ASN.1 decoding.
    MalformedDer,
    /// The certificate validity window could not be converted or `now` falls
    /// outside `[notBefore, notAfter)`.
    OutsideValidityWindow,
    /// The leaf certificate asserts `BasicConstraints.ca == true`.
    LeafIsCa,
    /// The leaf certificate carries an Extended Key Usage extension that omits
    /// `id-kp-clientAuth`.
    MissingClientAuthEku,
    /// The leaf certificate carries malformed or excessive extensions or SANs.
    MalformedExtensions,
}

impl fmt::Display for MtlsCertError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            MtlsCertError::SizeOutOfBounds => "client certificate DER length is out of bounds",
            MtlsCertError::MalformedDer => "client certificate DER is malformed",
            MtlsCertError::OutsideValidityWindow => {
                "client certificate is expired or not yet valid"
            }
            MtlsCertError::LeafIsCa => "client leaf certificate must not be a CA certificate",
            MtlsCertError::MissingClientAuthEku => {
                "client leaf certificate EKU does not authorize clientAuth"
            }
            MtlsCertError::MalformedExtensions => {
                "client leaf certificate extensions or SANs are malformed"
            }
        })
    }
}

impl Error for MtlsCertError {}

/// Parsed subject and Subject Alternative Name fields extracted from one
/// validated client leaf X.509 certificate before trust-provenance filtering.
struct ParsedClientLeaf {
    thumbprint: CertThumbprint,
    not_after: Timestamp,
    subject_dn: Option<String>,
    san_dns: Vec<String>,
    san_uri: Vec<String>,
    san_ip: Vec<IpAddr>,
    san_email: Vec<String>,
}

/// Reports whether `uri` begins with `spiffe://` using ASCII byte comparison
/// without slicing on UTF-8 character boundaries.
fn is_spiffe_uri(uri: &str) -> bool {
    let bytes = uri.as_bytes();
    bytes.len() >= 9 && bytes[..9].eq_ignore_ascii_case(b"spiffe://")
}

/// Parses and validates one DER-encoded X.509 client leaf certificate without
/// assigning trust provenance.
fn parse_client_leaf(leaf_der: &[u8], now: Timestamp) -> Result<ParsedClientLeaf, MtlsCertError> {
    if leaf_der.is_empty() || leaf_der.len() > MAX_CLIENT_CERT_DER_BYTES {
        return Err(MtlsCertError::SizeOutOfBounds);
    }

    let cert = Certificate::from_der(leaf_der).map_err(|_| MtlsCertError::MalformedDer)?;
    let tbs = cert.tbs_certificate();

    let not_before = x509_time_to_timestamp(tbs.validity().not_before)
        .ok_or(MtlsCertError::OutsideValidityWindow)?;
    let not_after = x509_time_to_timestamp(tbs.validity().not_after)
        .ok_or(MtlsCertError::OutsideValidityWindow)?;
    if now.as_millis() < not_before.as_millis() || now.as_millis() >= not_after.as_millis() {
        return Err(MtlsCertError::OutsideValidityWindow);
    }

    let mut san_dns = Vec::new();
    let mut san_uri = Vec::new();
    let mut san_ip = Vec::new();
    let mut san_email = Vec::new();

    if let Some(extensions) = tbs.extensions() {
        if extensions.len() > MAX_EXTENSIONS {
            return Err(MtlsCertError::MalformedExtensions);
        }
        let mut seen_basic_constraints = false;
        let mut seen_eku = false;
        let mut seen_san = false;
        let mut total_san_entries: usize = 0;

        for ext in extensions {
            if ext.extn_id == ID_CE_BASIC_CONSTRAINTS {
                if seen_basic_constraints {
                    return Err(MtlsCertError::MalformedExtensions);
                }
                seen_basic_constraints = true;
                let bc = BasicConstraints::from_der(ext.extn_value.as_bytes())
                    .map_err(|_| MtlsCertError::MalformedExtensions)?;
                if bc.ca {
                    return Err(MtlsCertError::LeafIsCa);
                }
            } else if ext.extn_id == ID_CE_EXT_KEY_USAGE {
                if seen_eku {
                    return Err(MtlsCertError::MalformedExtensions);
                }
                seen_eku = true;
                let eku = ExtendedKeyUsage::from_der(ext.extn_value.as_bytes())
                    .map_err(|_| MtlsCertError::MalformedExtensions)?;
                if !eku.0.contains(&ID_KP_CLIENT_AUTH) {
                    return Err(MtlsCertError::MissingClientAuthEku);
                }
            } else if ext.extn_id == ID_CE_SUBJECT_ALT_NAME {
                if seen_san {
                    return Err(MtlsCertError::MalformedExtensions);
                }
                seen_san = true;
                let san = SubjectAltName::from_der(ext.extn_value.as_bytes())
                    .map_err(|_| MtlsCertError::MalformedExtensions)?;
                total_san_entries = total_san_entries.saturating_add(san.0.len());
                if total_san_entries > MAX_SAN_ENTRIES {
                    return Err(MtlsCertError::MalformedExtensions);
                }
                for name in san.0 {
                    match name {
                        GeneralName::DnsName(dns) => {
                            san_dns.push(dns.as_str().to_owned());
                        }
                        GeneralName::UniformResourceIdentifier(uri) => {
                            san_uri.push(uri.as_str().to_owned());
                        }
                        GeneralName::Rfc822Name(email) => {
                            san_email.push(email.as_str().to_owned());
                        }
                        GeneralName::IpAddress(octets) => {
                            let raw = octets.as_bytes();
                            match raw.len() {
                                4 => {
                                    san_ip.push(IpAddr::V4(Ipv4Addr::new(
                                        raw[0], raw[1], raw[2], raw[3],
                                    )));
                                }
                                16 => {
                                    let arr: [u8; 16] = raw
                                        .try_into()
                                        .map_err(|_| MtlsCertError::MalformedExtensions)?;
                                    san_ip.push(IpAddr::V6(Ipv6Addr::from(arr)));
                                }
                                _ => return Err(MtlsCertError::MalformedExtensions),
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let dn_str = tbs.subject().to_string();
    let subject_dn = (!dn_str.is_empty()).then_some(dn_str);
    let thumbprint = CertThumbprint::from_der(leaf_der);

    Ok(ParsedClientLeaf {
        thumbprint,
        not_after,
        subject_dn,
        san_dns,
        san_uri,
        san_ip,
        san_email,
    })
}

/// Parses and validates one DER-encoded X.509 client leaf certificate into a
/// pure [`PresentedClientCert`] with explicit trust flags.
///
/// # Security Invariant
///
/// Pure, deterministic, panic-free parser suitable for direct unit testing and
/// fuzzing. Enforces leaf size `<= 16 KiB`, temporal validity `[notBefore,
/// notAfter)` against caller-supplied `now`, non-CA `BasicConstraints`,
/// `id-kp-clientAuth` whenever Extended Key Usage is present, and bounded
/// Subject Alternative Name extraction. Records the leaf `notAfter` instant on
/// every returned [`PresentedClientCert`] so persistent connections enforce
/// per-request expiration. Populates [`GeneralPkiAttrs`] strictly when
/// `general_ca_verified` is `true`, and constructs [`CertTrust::SpiffeOnly`]
/// or [`CertTrust::SelfSigned`] without general PKI attributes otherwise.
///
/// # Error Conditions
///
/// Returns [`MtlsCertError`] on any structural, size, temporal, CA, EKU, or
/// SAN validation failure.
pub fn extract_presented_client_cert(
    leaf_der: &[u8],
    now: Timestamp,
    general_ca_verified: bool,
    verified_spiffe: Option<SpiffeId>,
) -> Result<PresentedClientCert, MtlsCertError> {
    let parsed = parse_client_leaf(leaf_der, now)?;
    let trust = if general_ca_verified {
        let pki = GeneralPkiAttrs::new()
            .with_subject_dn(parsed.subject_dn)
            .with_san_dns(parsed.san_dns)
            .with_san_uri(parsed.san_uri)
            .with_san_ip(parsed.san_ip)
            .with_san_email(parsed.san_email);
        match verified_spiffe {
            Some(spiffe) => CertTrust::GeneralAndSpiffe { spiffe, pki },
            None => CertTrust::GeneralCa(pki),
        }
    } else if let Some(spiffe) = verified_spiffe {
        CertTrust::SpiffeOnly(spiffe)
    } else {
        CertTrust::SelfSigned
    };
    Ok(PresentedClientCert::new(parsed.thumbprint, trust).with_not_after(Some(parsed.not_after)))
}

/// Converts an X.509 `Time` (`UtcTime` or `GeneralTime`) into a [`Timestamp`].
fn x509_time_to_timestamp(time: Time) -> Option<Timestamp> {
    let duration = time.to_unix_duration();
    let millis = i64::try_from(duration.as_millis()).ok()?;
    Some(Timestamp::from_millis(millis))
}

/// Error raised when constructing [`MtlsClientCertVerifier`] from configured CA
/// bundles.
#[derive(Debug)]
pub struct MtlsConfigError {
    message: String,
}

impl MtlsConfigError {
    fn new(message: impl Into<String>) -> MtlsConfigError {
        MtlsConfigError {
            message: message.into(),
        }
    }
}

impl fmt::Display for MtlsConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for MtlsConfigError {}

/// Loads one PEM CA bundle file into a [`RootCertStore`], enforcing
/// [`MAX_CA_BUNDLE_BYTES`] and requiring at least one valid certificate.
fn load_pem_roots_into(path: &Path, store: &mut RootCertStore) -> Result<usize, MtlsConfigError> {
    let file = fs::File::open(path).map_err(|error| {
        MtlsConfigError::new(format!(
            "{}: cannot read CA certificate bundle: {error}",
            path.display()
        ))
    })?;
    let mut pem_bytes = Vec::new();
    file.take(MAX_CA_BUNDLE_BYTES as u64 + 1)
        .read_to_end(&mut pem_bytes)
        .map_err(|error| {
            MtlsConfigError::new(format!(
                "{}: cannot read CA certificate bundle: {error}",
                path.display()
            ))
        })?;
    if pem_bytes.len() > MAX_CA_BUNDLE_BYTES {
        return Err(MtlsConfigError::new(format!(
            "{}: CA certificate bundle exceeds maximum size of {MAX_CA_BUNDLE_BYTES} bytes",
            path.display()
        )));
    }
    let mut count = 0_usize;
    for item in CertificateDer::pem_slice_iter(&pem_bytes) {
        let cert = item.map_err(|_| {
            MtlsConfigError::new(format!(
                "{}: malformed PEM certificate in CA bundle",
                path.display()
            ))
        })?;
        store.add(cert).map_err(|_| {
            MtlsConfigError::new(format!(
                "{}: invalid X.509 certificate in CA bundle",
                path.display()
            ))
        })?;
        count += 1;
    }
    if count == 0 {
        return Err(MtlsConfigError::new(format!(
            "{}: CA certificate bundle contains zero PEM certificates",
            path.display()
        )));
    }
    Ok(count)
}

/// Builds a pure-Rust `WebPkiClientVerifier` backed by `persica_tls::provider()`
/// for one CA trust store.
fn build_webpki_verifier(
    roots: Arc<RootCertStore>,
) -> Result<Arc<dyn ClientCertVerifier>, MtlsConfigError> {
    WebPkiClientVerifier::builder_with_provider(roots, Arc::new(crypto_provider()))
        .build()
        .map_err(|error| {
            MtlsConfigError::new(format!(
                "cannot construct client certificate verifier: {error}"
            ))
        })
}

/// Non-secret summary of an active mutual TLS client trust snapshot.
///
/// # Security invariant
///
/// Carries only certificate counts, trust-domain counts, and the self-signed
/// opt-in flag, with zero filesystem paths, trust-domain names, or PEM bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtlsTrustSummary {
    /// Number of trusted general PKI CA certificates loaded.
    pub general_ca_certs: usize,
    /// Total number of trusted SPIFFE CA certificates loaded across all trust
    /// domains.
    pub spiffe_ca_certs: usize,
    /// Number of isolated SPIFFE trust domains configured.
    pub spiffe_trust_domains: usize,
    /// Whether RFC 8705 section 2.2 `self_signed_tls_client_auth` is enabled.
    pub allow_self_signed: bool,
}

/// Custom [`ClientCertVerifier`] supporting general PKI `tls_client_auth`,
/// strictly isolated per-trust-domain SPIFFE X.509-SVIDs, and opt-in RFC 8705
/// section 2.2 `self_signed_tls_client_auth`.
///
/// # Security Invariant
///
/// - Offers client authentication without making it mandatory at the TLS layer
///   so unauthenticated requests fail closed inside `carozo` with standard
///   OAuth errors.
/// - Always enforces TLS 1.3 `CertificateVerify` proof-of-possession via
///   [`persica_tls::SUPPORTED_VERIFY_ALGORITHMS`], including for self-signed
///   certificates.
/// - Verifies `spiffe://<domain>/...` URI SANs strictly against the CA bundle
///   registered for `<domain>` and strips unverified `spiffe://` URIs whenever
///   SPIFFE trust bundles are configured, preventing cross-trust-domain
///   impersonation.
pub struct MtlsClientCertVerifier {
    general_verifier: Option<Arc<dyn ClientCertVerifier>>,
    spiffe_verifiers: BTreeMap<String, Arc<dyn ClientCertVerifier>>,
    allow_self_signed: bool,
    hint_subjects: Vec<DistinguishedName>,
    summary: MtlsTrustSummary,
}

impl fmt::Debug for MtlsClientCertVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MtlsClientCertVerifier")
            .field("has_general_ca", &self.general_verifier.is_some())
            .field("spiffe_trust_domains", &self.spiffe_verifiers.len())
            .field("allow_self_signed", &self.allow_self_signed)
            .finish()
    }
}

impl MtlsClientCertVerifier {
    /// Builds a verifier from configured general CA PEM paths, per-trust-domain
    /// SPIFFE CA bundles, and the `allow_self_signed` flag.
    ///
    /// # Error Conditions
    ///
    /// Returns [`MtlsConfigError`] when no trust mechanism (`client_ca_certs`,
    /// `spiffe_trust_bundles`, or `allow_self_signed`) is enabled, or when any
    /// CA bundle file cannot be read or parsed.
    pub fn from_files(
        client_ca_certs: &[PathBuf],
        spiffe_trust_bundles: &BTreeMap<String, PathBuf>,
        allow_self_signed: bool,
    ) -> Result<MtlsClientCertVerifier, MtlsConfigError> {
        if client_ca_certs.is_empty() && spiffe_trust_bundles.is_empty() && !allow_self_signed {
            return Err(MtlsConfigError::new(
                "[mtls] requires at least one client_ca_certs bundle, one spiffe_trust_bundles entry, or allow_self_signed = true",
            ));
        }

        let mut hint_subjects = Vec::new();
        let mut general_ca_certs = 0_usize;
        let general_verifier = if client_ca_certs.is_empty() {
            None
        } else {
            let mut roots = RootCertStore::empty();
            for path in client_ca_certs {
                general_ca_certs += load_pem_roots_into(path, &mut roots)?;
            }
            hint_subjects.extend(roots.subjects());
            Some(build_webpki_verifier(Arc::new(roots))?)
        };

        let mut spiffe_ca_certs = 0_usize;
        let mut spiffe_verifiers = BTreeMap::new();
        for (domain, path) in spiffe_trust_bundles {
            let mut roots = RootCertStore::empty();
            spiffe_ca_certs += load_pem_roots_into(path, &mut roots)?;
            hint_subjects.extend(roots.subjects());
            spiffe_verifiers.insert(domain.clone(), build_webpki_verifier(Arc::new(roots))?);
        }

        let summary = MtlsTrustSummary {
            general_ca_certs,
            spiffe_ca_certs,
            spiffe_trust_domains: spiffe_verifiers.len(),
            allow_self_signed,
        };

        Ok(MtlsClientCertVerifier {
            general_verifier,
            spiffe_verifiers,
            allow_self_signed,
            hint_subjects,
            summary,
        })
    }

    /// Returns the non-secret summary counts for this immutable verifier.
    ///
    /// # Security invariant
    ///
    /// Returns only counts and boolean flags with zero filesystem paths or PEM
    /// bytes.
    #[must_use]
    pub const fn summary(&self) -> MtlsTrustSummary {
        self.summary
    }

    /// Verifies a SPIFFE X.509-SVID chain strictly when the leaf carries
    /// exactly one `spiffe://` URI SAN and chains to the trust-domain CA
    /// bundle registered for that exact trust domain.
    fn verify_single_spiffe_svid(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
        san_uris: &[String],
    ) -> Option<SpiffeId> {
        let mut spiffe_uris = san_uris.iter().filter(|uri| is_spiffe_uri(uri));
        let single_uri = spiffe_uris.next()?;
        if spiffe_uris.next().is_some() {
            // Per the SPIFFE X.509-SVID specification, an SVID carries exactly
            // one SPIFFE ID URI SAN; reject multi-SPIFFE leaves as invalid.
            return None;
        }
        let spiffe = SpiffeId::parse(single_uri).ok()?;
        let domain_verifier = self.spiffe_verifiers.get(spiffe.trust_domain())?;
        domain_verifier
            .verify_client_cert(end_entity, intermediates, now)
            .ok()?;
        Some(spiffe)
    }

    /// Evaluates a verified peer certificate chain immediately after the TLS
    /// 1.3 handshake completes and constructs a pure [`PresentedClientCert`].
    ///
    /// # Security Invariant
    ///
    /// Establishes explicit [`CertTrust`] provenance separating self-signed
    /// leaves, general PKI CA verification, and isolated SPIFFE trust-domain
    /// verification. Attempts SPIFFE verification only when the leaf carries
    /// exactly one `spiffe://` URI SAN. When general CA verification does not
    /// succeed, strips `subject_dn`, `san_dns`, `san_ip`, `san_email`, and all
    /// non-SPIFFE `san_uri` entries so a SPIFFE trust-domain CA or self-signed
    /// leaf cannot satisfy general PKI `tls_client_auth` constraints.
    #[must_use]
    pub fn extract_verified_peer(
        &self,
        peer_certs: Option<&[CertificateDer<'_>]>,
        now: Timestamp,
    ) -> Option<PresentedClientCert> {
        let certs = peer_certs?;
        if certs.is_empty() || certs.len() > MAX_CLIENT_CERT_CHAIN_LEN {
            return None;
        }
        let end_entity = &certs[0];
        let intermediates = &certs[1..];
        let unix_time = timestamp_to_unix_time(now)?;

        let parsed = parse_client_leaf(end_entity.as_ref(), now).ok()?;

        let verified_spiffe_id =
            self.verify_single_spiffe_svid(end_entity, intermediates, unix_time, &parsed.san_uri);

        let general_ok = self.general_verifier.as_ref().is_some_and(|verifier| {
            verifier
                .verify_client_cert(end_entity, intermediates, unix_time)
                .is_ok()
        });

        let trust = if general_ok {
            // Under general CA trust, reject multi-SPIFFE leaves for SPIFFE URI
            // matching and strip any unverified `spiffe://` URI SAN whenever
            // SPIFFE trust bundles are configured.
            let spiffe_uri_count = parsed
                .san_uri
                .iter()
                .filter(|uri| is_spiffe_uri(uri))
                .count();
            let verified_spiffe_str = verified_spiffe_id.as_ref().map(SpiffeId::as_str);
            let filtered_uris: Vec<String> = parsed
                .san_uri
                .iter()
                .filter(|uri| {
                    if is_spiffe_uri(uri) {
                        if spiffe_uri_count != 1 {
                            return false;
                        }
                        if !self.spiffe_verifiers.is_empty() {
                            return verified_spiffe_str == Some(uri.as_str());
                        }
                    }
                    true
                })
                .cloned()
                .collect();
            let pki = GeneralPkiAttrs::new()
                .with_subject_dn(parsed.subject_dn)
                .with_san_dns(parsed.san_dns)
                .with_san_uri(filtered_uris)
                .with_san_ip(parsed.san_ip)
                .with_san_email(parsed.san_email);
            match verified_spiffe_id {
                Some(spiffe) => CertTrust::GeneralAndSpiffe { spiffe, pki },
                None => CertTrust::GeneralCa(pki),
            }
        } else if let Some(spiffe) = verified_spiffe_id {
            CertTrust::SpiffeOnly(spiffe)
        } else if self.allow_self_signed {
            CertTrust::SelfSigned
        } else {
            return None;
        };

        Some(
            PresentedClientCert::new(parsed.thumbprint, trust)
                .with_not_after(Some(parsed.not_after)),
        )
    }
}

impl ClientCertVerifier for MtlsClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hint_subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if 1 + intermediates.len() > MAX_CLIENT_CERT_CHAIN_LEN {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let now_ms = i64::try_from(now.as_secs())
            .ok()
            .and_then(|secs| secs.checked_mul(1_000))
            .ok_or(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ))?;
        let parsed = parse_client_leaf(end_entity.as_ref(), Timestamp::from_millis(now_ms))
            .map_err(|error| match error {
                MtlsCertError::OutsideValidityWindow => {
                    rustls::Error::InvalidCertificate(rustls::CertificateError::Expired)
                }
                MtlsCertError::LeafIsCa | MtlsCertError::MissingClientAuthEku => {
                    rustls::Error::InvalidCertificate(rustls::CertificateError::InvalidPurpose)
                }
                MtlsCertError::SizeOutOfBounds
                | MtlsCertError::MalformedDer
                | MtlsCertError::MalformedExtensions => {
                    rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
                }
            })?;

        // 1. If the leaf carries exactly one SPIFFE URI SAN matching a
        //    registered trust domain bundle, verify strictly against that
        //    trust domain CA bundle.
        if self
            .verify_single_spiffe_svid(end_entity, intermediates, now, &parsed.san_uri)
            .is_some()
        {
            return Ok(ClientCertVerified::assertion());
        }

        // 2. Otherwise verify against general PKI CA trust anchors.
        if let Some(ref verifier) = self.general_verifier
            && verifier
                .verify_client_cert(end_entity, intermediates, now)
                .is_ok()
        {
            return Ok(ClientCertVerified::assertion());
        }

        // 3. Otherwise admit valid self-signed leaves when explicitly enabled
        //    (TLS 1.3 still enforces CertificateVerify private-key PoP, and
        //    carozo checks pinned thumbprints for self_signed_tls_client_auth).
        if self.allow_self_signed {
            return Ok(ClientCertVerified::assertion());
        }

        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::InappropriateHandshakeMessage {
            expect_types: Vec::new(),
            got_type: rustls::HandshakeType::CertificateVerify,
        })
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &persica_tls::SUPPORTED_VERIFY_ALGORITHMS,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        persica_tls::SUPPORTED_VERIFY_ALGORITHMS.supported_schemes()
    }
}

/// Reloadable mutual TLS client trust configuration specification.
///
/// # Security invariant
///
/// Holds only filesystem paths to public PEM CA bundles and the self-signed
/// opt-in flag, never private keys or listener addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtlsTrustSpec {
    client_ca_certs: Vec<PathBuf>,
    spiffe_trust_bundles: BTreeMap<String, PathBuf>,
    allow_self_signed: bool,
}

impl MtlsTrustSpec {
    /// Builds a trust specification from a parsed [`MtlsConfig`].
    #[must_use]
    pub fn from_config(config: &MtlsConfig) -> MtlsTrustSpec {
        MtlsTrustSpec {
            client_ca_certs: config.client_ca_certs().to_vec(),
            spiffe_trust_bundles: config.spiffe_trust_bundles().clone(),
            allow_self_signed: config.allow_self_signed(),
        }
    }

    /// Builds a trust specification from explicit general CA paths,
    /// per-trust-domain SPIFFE CA bundles, and the `allow_self_signed` flag.
    #[must_use]
    pub fn new(
        client_ca_certs: Vec<PathBuf>,
        spiffe_trust_bundles: BTreeMap<String, PathBuf>,
        allow_self_signed: bool,
    ) -> MtlsTrustSpec {
        MtlsTrustSpec {
            client_ca_certs,
            spiffe_trust_bundles,
            allow_self_signed,
        }
    }

    /// Returns the configured general PKI CA bundle paths.
    #[must_use]
    pub fn client_ca_certs(&self) -> &[PathBuf] {
        &self.client_ca_certs
    }

    /// Returns the configured per-trust-domain SPIFFE CA bundle map.
    #[must_use]
    pub const fn spiffe_trust_bundles(&self) -> &BTreeMap<String, PathBuf> {
        &self.spiffe_trust_bundles
    }

    /// Reports whether `self_signed_tls_client_auth` is enabled.
    #[must_use]
    pub const fn allow_self_signed(&self) -> bool {
        self.allow_self_signed
    }

    /// Returns every configured CA bundle path in sorted, deduplicated order.
    #[must_use]
    pub fn watched_paths(&self) -> Vec<PathBuf> {
        let mut paths =
            Vec::with_capacity(self.client_ca_certs.len() + self.spiffe_trust_bundles.len());
        paths.extend(self.client_ca_certs.iter().cloned());
        paths.extend(self.spiffe_trust_bundles.values().cloned());
        paths.sort();
        paths.dedup();
        paths
    }
}

/// Immutable active mutual TLS acceptor and verifier pair bound to one
/// trust-bundle generation.
///
/// # Security invariant
///
/// Couples the [`TlsAcceptor`] and [`MtlsClientCertVerifier`] of one load
/// generation inside one shared allocation so a connection handshake and its
/// post-handshake peer certificate extraction always evaluate the same trust
/// anchors.
pub(crate) struct MtlsActiveTrust {
    acceptor: TlsAcceptor,
    verifier: Arc<MtlsClientCertVerifier>,
    summary: MtlsTrustSummary,
}

impl MtlsActiveTrust {
    /// Returns the TLS 1.3 acceptor for this trust generation.
    pub(crate) fn acceptor(&self) -> &TlsAcceptor {
        &self.acceptor
    }

    /// Returns the immutable client certificate verifier for this trust
    /// generation.
    pub(crate) fn verifier(&self) -> &Arc<MtlsClientCertVerifier> {
        &self.verifier
    }
}

/// File metadata fingerprint that detects both in-place updates and atomic
/// `rename()` replacements on Unix filesystems.
///
/// # Security invariant
///
/// Captures only non-secret filesystem metadata (modification timestamp, byte
/// length, and Unix device/inode numbers) and never reads file contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileFingerprint {
    modified: Option<std::time::SystemTime>,
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

/// Sorted map of watched bundle paths to their observed [`FileFingerprint`].
pub type FileFingerprintMap = BTreeMap<PathBuf, Option<FileFingerprint>>;

/// Reads metadata fingerprints for every watched trust-bundle path.
///
/// # Security invariant
///
/// Performs metadata-only `stat` calls and returns `None` for any path that
/// cannot be stated, never exposing file contents.
#[must_use]
pub fn read_file_fingerprints(paths: &[PathBuf]) -> FileFingerprintMap {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt as _;

    paths
        .iter()
        .map(|path| {
            let fingerprint = fs::metadata(path).ok().map(|meta| FileFingerprint {
                modified: meta.modified().ok(),
                len: meta.len(),
                #[cfg(unix)]
                dev: meta.dev(),
                #[cfg(unix)]
                ino: meta.ino(),
            });
            (path.clone(), fingerprint)
        })
        .collect()
}

/// Internal state protected by [`MtlsTrust`]'s read-write lock.
struct MtlsTrustState {
    spec: MtlsTrustSpec,
    active: Arc<MtlsActiveTrust>,
    fingerprints: FileFingerprintMap,
}

/// Staged replacement mutual TLS trust snapshot ready for atomic commit.
///
/// # Security invariant
///
/// Holds the exclusive reload lock until [`StagedMtlsReload::commit`] installs
/// the validated snapshot atomically or drop discards the staged snapshot
/// without modifying active trust anchors.
pub struct StagedMtlsReload<'a> {
    trust: &'a MtlsTrust,
    _reload_guard: MutexGuard<'a, ()>,
    next_spec: MtlsTrustSpec,
    next_active: Arc<MtlsActiveTrust>,
    next_fingerprints: FileFingerprintMap,
}

impl StagedMtlsReload<'_> {
    /// Atomically publishes the staged trust snapshot and returns its summary.
    ///
    /// # Security invariant
    ///
    /// Performs an infallible pointer swap under a brief write lock so active
    /// connections continue undisturbed while every new handshake uses the
    /// replacement acceptor, verifier, `CertificateRequest` hints, and fresh
    /// TLS 1.3 session state.
    #[must_use]
    pub fn commit(self) -> MtlsTrustSummary {
        let summary = self.next_active.summary;
        let mut guard = self
            .trust
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        guard.spec = self.next_spec;
        guard.active = self.next_active;
        guard.fingerprints = self.next_fingerprints;
        summary
    }
}

/// Atomic live manager for mutual TLS general CA and SPIFFE trust bundles.
///
/// # Security invariant
///
/// Serializes all reload attempts behind a dedicated mutex, validates every
/// replacement CA bundle and builds a fresh TLS 1.3 server configuration
/// sharing [`Tls`]'s reloadable leaf certificate state before swapping the
/// active snapshot atomically. Any rejected reload leaves the previous trust
/// anchors intact and disrupts zero established connections.
#[derive(Clone)]
pub struct MtlsTrust {
    tls: Tls,
    state: Arc<RwLock<MtlsTrustState>>,
    reload_lock: Arc<Mutex<()>>,
}

impl fmt::Debug for MtlsTrust {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MtlsTrust")
            .field("summary", &self.summary())
            .finish_non_exhaustive()
    }
}

impl MtlsTrust {
    /// Builds one immutable [`MtlsActiveTrust`] generation from `tls` and
    /// `spec`, capturing the pre-read file metadata fingerprints atomically.
    fn build_active(
        tls: &Tls,
        spec: &MtlsTrustSpec,
    ) -> Result<(Arc<MtlsActiveTrust>, FileFingerprintMap), MtlsConfigError> {
        let fingerprints = read_file_fingerprints(&spec.watched_paths());
        let verifier = Arc::new(MtlsClientCertVerifier::from_files(
            &spec.client_ca_certs,
            &spec.spiffe_trust_bundles,
            spec.allow_self_signed,
        )?);
        let summary = verifier.summary();
        let server_config = tls
            .mtls_server_config(Arc::clone(&verifier) as Arc<dyn ClientCertVerifier>)
            .map_err(|error| {
                MtlsConfigError::new(format!(
                    "cannot construct mutual TLS server configuration: {error}"
                ))
            })?;
        Ok((
            Arc::new(MtlsActiveTrust {
                acceptor: TlsAcceptor::from(server_config),
                verifier,
                summary,
            }),
            fingerprints,
        ))
    }

    /// Loads initial mutual TLS trust bundles from `spec` and binds them to
    /// `tls`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`MtlsConfigError`] when `spec` enables no trust mechanism, when
    /// any CA bundle fails size or PEM validation, or when TLS 1.3 engine
    /// configuration fails.
    pub fn load(tls: Tls, spec: MtlsTrustSpec) -> Result<MtlsTrust, MtlsConfigError> {
        let (active, fingerprints) = MtlsTrust::build_active(&tls, &spec)?;
        Ok(MtlsTrust {
            tls,
            state: Arc::new(RwLock::new(MtlsTrustState {
                spec,
                active,
                fingerprints,
            })),
            reload_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Stages a reload using the currently active [`MtlsTrustSpec`] without
    /// publishing it yet.
    ///
    /// # Security invariant
    ///
    /// Acquires the exclusive reload lock, loads and validates all general CA
    /// and SPIFFE bundles from disk, and constructs a fresh TLS 1.3 server
    /// configuration before returning. Dropping the returned
    /// [`StagedMtlsReload`] rolls back the reload cleanly.
    ///
    /// # Error Conditions
    ///
    /// Returns [`MtlsConfigError`] when any configured bundle cannot be read,
    /// exceeds [`MAX_CA_BUNDLE_BYTES`], or contains invalid PEM or X.509 data.
    pub fn begin_reload(&self) -> Result<StagedMtlsReload<'_>, MtlsConfigError> {
        let reload_guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current_spec = self
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .spec
            .clone();
        let (next_active, next_fingerprints) = MtlsTrust::build_active(&self.tls, &current_spec)?;
        Ok(StagedMtlsReload {
            trust: self,
            _reload_guard: reload_guard,
            next_spec: current_spec,
            next_active,
            next_fingerprints,
        })
    }

    /// Stages a reload using a replacement [`MtlsTrustSpec`] without
    /// publishing it yet.
    fn begin_reload_with_spec(
        &self,
        next_spec: MtlsTrustSpec,
    ) -> Result<StagedMtlsReload<'_>, MtlsConfigError> {
        let reload_guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (next_active, next_fingerprints) = MtlsTrust::build_active(&self.tls, &next_spec)?;
        Ok(StagedMtlsReload {
            trust: self,
            _reload_guard: reload_guard,
            next_spec,
            next_active,
            next_fingerprints,
        })
    }

    /// Atomically reloads all currently configured general CA and SPIFFE trust
    /// bundles from disk.
    ///
    /// # Error Conditions
    ///
    /// Returns [`MtlsConfigError`] and preserves the previous trust snapshot
    /// whenever any bundle fails validation.
    pub fn reload(&self) -> Result<MtlsTrustSummary, MtlsConfigError> {
        Ok(self.begin_reload()?.commit())
    }

    /// Atomically replaces the active trust specification and reloads all
    /// general CA and SPIFFE trust bundles from `next_spec`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`MtlsConfigError`] and preserves the previous trust
    /// specification and snapshot whenever `next_spec` or any bundle fails
    /// validation.
    pub fn reload_with_spec(
        &self,
        next_spec: MtlsTrustSpec,
    ) -> Result<MtlsTrustSummary, MtlsConfigError> {
        Ok(self.begin_reload_with_spec(next_spec)?.commit())
    }

    /// Returns every bundle path currently watched by this trust manager in
    /// sorted, deduplicated order.
    #[must_use]
    pub fn current_paths(&self) -> Vec<PathBuf> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .spec
            .watched_paths()
    }

    /// Returns the file metadata fingerprints recorded during the most recent
    /// successful load or reload.
    ///
    /// # Security invariant
    ///
    /// Updated atomically alongside the active verifier snapshot so automatic
    /// pollers never trigger duplicate reloads or duplicate audit records
    /// after a `SIGHUP` or administrative reload.
    #[must_use]
    pub fn last_loaded_fingerprints(&self) -> FileFingerprintMap {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .fingerprints
            .clone()
    }

    /// Returns the non-secret summary of the active trust snapshot.
    #[must_use]
    pub fn summary(&self) -> MtlsTrustSummary {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .active
            .summary
    }

    /// Clones one consistent active acceptor and verifier snapshot for a
    /// single incoming mutual TLS connection.
    #[must_use]
    pub(crate) fn snapshot(&self) -> Arc<MtlsActiveTrust> {
        Arc::clone(
            &self
                .state
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .active,
        )
    }

    /// Clones the currently active immutable [`MtlsClientCertVerifier`].
    #[must_use]
    pub fn verifier_snapshot(&self) -> Arc<MtlsClientCertVerifier> {
        Arc::clone(self.snapshot().verifier())
    }
}

/// Converts a [`Timestamp`] into `rustls::pki_types::UnixTime`.
fn timestamp_to_unix_time(ts: Timestamp) -> Option<UnixTime> {
    let secs = u64::try_from(ts.as_millis() / 1_000).ok()?;
    Some(UnixTime::since_unix_epoch(core::time::Duration::from_secs(
        secs,
    )))
}

#[cfg(test)]
mod tests {
    use core::str::FromStr as _;
    use core::time::Duration;
    use std::time::{SystemTime, UNIX_EPOCH};

    use carozo::TlsClientAuthSubject;
    use carozo_crypto::sha256;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use p256::pkcs8::LineEnding;
    use x509_cert::TbsCertificate;
    use x509_cert::builder::profile::BuilderProfile;
    use x509_cert::builder::{Builder as _, CertificateBuilder, Error as BuilderError};
    use x509_cert::der::asn1::{Ia5String, OctetString};
    use x509_cert::der::{Encode as _, EncodePem as _};
    use x509_cert::ext::pkix::{AuthorityKeyIdentifier, KeyUsage, KeyUsages, SubjectKeyIdentifier};
    use x509_cert::ext::{Extension, ToExtension};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
    use x509_cert::time::Validity;

    use super::*;

    struct TestCa {
        key: P256SigningKey,
        subject: Name,
        ski: [u8; 20],
        cert_pem: String,
    }

    fn push_ext<E>(
        extensions: &mut Vec<Extension>,
        subject: &Name,
        extension: E,
    ) -> Result<(), BuilderError>
    where
        E: ToExtension<Error = x509_cert::der::Error>,
    {
        extensions.push(extension.to_extension(subject, extensions)?);
        Ok(())
    }

    fn p256_key(seed: u8) -> P256SigningKey {
        let mut scalar = [0_u8; 32];
        for (idx, byte) in scalar.iter_mut().enumerate() {
            *byte = seed
                .wrapping_mul(19)
                .wrapping_add(idx as u8)
                .wrapping_add(3);
        }
        P256SigningKey::from_slice(&scalar).expect("valid P-256 scalar")
    }

    fn validity_around(now_secs: u64) -> Validity {
        let nb = UNIX_EPOCH + Duration::from_secs(now_secs.saturating_sub(300));
        let na = UNIX_EPOCH + Duration::from_secs(now_secs.saturating_add(86_400));
        Validity::new(
            Time::try_from(nb).expect("valid notBefore"),
            Time::try_from(na).expect("valid notAfter"),
        )
    }

    struct CaProfile {
        subject: Name,
        ski: [u8; 20],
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
            _spk: SubjectPublicKeyInfoRef<'_>,
            _ipk: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> Result<Vec<Extension>, BuilderError> {
            let mut exts = Vec::new();
            push_ext(
                &mut exts,
                tbs.subject(),
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: Some(0),
                },
            )?;
            push_ext(
                &mut exts,
                tbs.subject(),
                &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
            )?;
            push_ext(
                &mut exts,
                tbs.subject(),
                &SubjectKeyIdentifier(OctetString::new(self.ski.as_slice())?),
            )?;
            Ok(exts)
        }
    }

    struct LeafProfile {
        issuer: Name,
        subject: Name,
        ca_ski: [u8; 20],
        sans: Vec<GeneralName>,
    }

    impl BuilderProfile for LeafProfile {
        fn get_issuer(&self, _subject: &Name) -> Name {
            self.issuer.clone()
        }
        fn get_subject(&self) -> Name {
            self.subject.clone()
        }
        fn build_extensions(
            &self,
            _spk: SubjectPublicKeyInfoRef<'_>,
            _ipk: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> Result<Vec<Extension>, BuilderError> {
            let mut exts = Vec::new();
            push_ext(
                &mut exts,
                tbs.subject(),
                &BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                },
            )?;
            push_ext(
                &mut exts,
                tbs.subject(),
                &KeyUsage(KeyUsages::DigitalSignature.into()),
            )?;
            push_ext(
                &mut exts,
                tbs.subject(),
                &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
            )?;
            push_ext(
                &mut exts,
                tbs.subject(),
                &AuthorityKeyIdentifier {
                    key_identifier: Some(OctetString::new(self.ca_ski.as_slice())?),
                    authority_cert_issuer: None,
                    authority_cert_serial_number: None,
                },
            )?;
            if !self.sans.is_empty() {
                push_ext(&mut exts, tbs.subject(), &SubjectAltName(self.sans.clone()))?;
            }
            Ok(exts)
        }
    }

    fn mint_ca(cn: &str, seed: u8, now_secs: u64) -> TestCa {
        let key = p256_key(seed);
        let spki = SubjectPublicKeyInfoOwned::from_key(key.verifying_key()).expect("spki");
        let digest = sha256(spki.subject_public_key.raw_bytes());
        let mut ski = [0_u8; 20];
        ski.copy_from_slice(&digest[..20]);
        let subject = Name::from_str(&format!("CN={cn}")).expect("valid CN");
        let serial = SerialNumber::new(&[seed.max(1), 0x11, 0x22]).expect("serial");
        let cert = CertificateBuilder::new(
            CaProfile {
                subject: subject.clone(),
                ski,
            },
            serial,
            validity_around(now_secs),
            spki,
        )
        .expect("ca builder")
        .build::<_, p256::ecdsa::DerSignature>(&key)
        .expect("ca cert");
        TestCa {
            key,
            subject,
            ski,
            cert_pem: cert.to_pem(LineEnding::LF).expect("ca PEM"),
        }
    }

    fn mint_leaf(
        ca: &TestCa,
        cn: &str,
        sans: Vec<GeneralName>,
        seed: u8,
        now_secs: u64,
    ) -> CertificateDer<'static> {
        let leaf_key = p256_key(seed);
        let spki = SubjectPublicKeyInfoOwned::from_key(leaf_key.verifying_key()).expect("spki");
        let subject = Name::from_str(&format!("CN={cn}")).expect("valid CN");
        let serial = SerialNumber::new(&[seed.max(1), 0x33, 0x44]).expect("serial");
        let cert = CertificateBuilder::new(
            LeafProfile {
                issuer: ca.subject.clone(),
                subject,
                ca_ski: ca.ski,
                sans,
            },
            serial,
            validity_around(now_secs),
            spki,
        )
        .expect("leaf builder")
        .build::<_, p256::ecdsa::DerSignature>(&ca.key)
        .expect("leaf cert");
        CertificateDer::from(cert.to_der().expect("leaf DER"))
    }

    fn verifier_from_pems(
        general_pem: Option<&str>,
        spiffe_pems: &[(&str, &str)],
        allow_self_signed: bool,
    ) -> MtlsClientCertVerifier {
        let mut hint_subjects = Vec::new();
        let mut general_ca_certs = 0_usize;
        let general_verifier = general_pem.map(|pem| {
            let mut roots = RootCertStore::empty();
            for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots.add(item.expect("valid PEM")).expect("root adds");
                general_ca_certs += 1;
            }
            hint_subjects.extend(roots.subjects());
            build_webpki_verifier(Arc::new(roots)).expect("general verifier")
        });
        let mut spiffe_ca_certs = 0_usize;
        let mut spiffe_verifiers = BTreeMap::new();
        for (domain, pem) in spiffe_pems {
            let mut roots = RootCertStore::empty();
            for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots.add(item.expect("valid PEM")).expect("root adds");
                spiffe_ca_certs += 1;
            }
            hint_subjects.extend(roots.subjects());
            spiffe_verifiers.insert(
                (*domain).to_owned(),
                build_webpki_verifier(Arc::new(roots)).expect("spiffe verifier"),
            );
        }
        let summary = MtlsTrustSummary {
            general_ca_certs,
            spiffe_ca_certs,
            spiffe_trust_domains: spiffe_verifiers.len(),
            allow_self_signed,
        };
        MtlsClientCertVerifier {
            general_verifier,
            spiffe_verifiers,
            allow_self_signed,
            hint_subjects,
            summary,
        }
    }

    #[test]
    fn spiffe_only_leaf_strips_forged_general_pki_subjects_and_sans() {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let now = Timestamp::from_millis((now_secs as i64) * 1_000);

        let general_ca = mint_ca("General PKI Root", 1, now_secs);
        let spiffe_ca = mint_ca("SPIFFE Mesh Root", 2, now_secs);

        let forged_leaf = mint_leaf(
            &spiffe_ca,
            "victim-general-service",
            vec![
                GeneralName::UniformResourceIdentifier(
                    Ia5String::new("spiffe://mesh.example/ns/prod/sa/api").expect("spiffe uri"),
                ),
                GeneralName::DnsName(Ia5String::new("victim.general.example").expect("dns")),
                GeneralName::Rfc822Name(Ia5String::new("victim@general.example").expect("email")),
                GeneralName::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
                GeneralName::UniformResourceIdentifier(
                    Ia5String::new("https://victim.general.example/workload").expect("https uri"),
                ),
            ],
            10,
            now_secs,
        );

        let verifier = verifier_from_pems(
            Some(&general_ca.cert_pem),
            &[("mesh.example", &spiffe_ca.cert_pem)],
            false,
        );
        let presented = verifier
            .extract_verified_peer(Some(&[forged_leaf]), now)
            .expect("SPIFFE-only leaf extracts");

        let expected_id =
            SpiffeId::parse("spiffe://mesh.example/ns/prod/sa/api").expect("valid spiffe id");
        let expected_not_after = Timestamp::from_millis(((now_secs + 86_400) as i64) * 1_000);
        assert_eq!(
            presented.trust(),
            &CertTrust::SpiffeOnly(expected_id.clone())
        );
        assert_eq!(presented.verified_spiffe_id(), Some(&expected_id));
        assert_eq!(presented.not_after(), Some(expected_not_after));
        assert!(!presented.is_expired_at(now));
        assert!(presented.is_expired_at(expected_not_after));
        assert!(!presented.is_general_ca_verified());
        // Defense-in-depth: all general PKI subject/SAN fields are absent on SpiffeOnly.
        assert_eq!(presented.subject_dn(), None);
        assert!(presented.san_dns().is_empty());
        assert!(presented.san_ip().is_empty());
        assert!(presented.san_email().is_empty());
        assert!(presented.san_uri().is_empty());

        // General PKI tls_client_auth constraints must all fail closed.
        assert!(!presented.matches_tls_client_auth(
            &TlsClientAuthSubject::subject_dn("CN=victim-general-service").expect("dn"),
        ));
        assert!(!presented.matches_tls_client_auth(
            &TlsClientAuthSubject::san_dns("victim.general.example").expect("dns"),
        ));
        assert!(!presented.matches_tls_client_auth(
            &TlsClientAuthSubject::san_email("victim@general.example").expect("email"),
        ));
        assert!(
            !presented.matches_tls_client_auth(&TlsClientAuthSubject::san_ip(IpAddr::V4(
                Ipv4Addr::new(192, 0, 2, 10),
            )))
        );
        assert!(!presented.matches_tls_client_auth(
            &TlsClientAuthSubject::san_uri("https://victim.general.example/workload").expect("uri"),
        ));

        // The leaf still authenticates its own matching SPIFFE client.
        assert!(presented.matches_tls_client_auth(
            &TlsClientAuthSubject::san_uri("spiffe://mesh.example/ns/prod/sa/api").expect("spiffe"),
        ));
    }

    #[test]
    fn multi_spiffe_uri_leaf_is_rejected_as_invalid_svid() {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let now = Timestamp::from_millis((now_secs as i64) * 1_000);
        let unix_time = timestamp_to_unix_time(now).expect("unix time");

        let spiffe_ca = mint_ca("SPIFFE Dual Root", 3, now_secs);
        let dual_leaf = mint_leaf(
            &spiffe_ca,
            "dual-svid",
            vec![
                GeneralName::UniformResourceIdentifier(
                    Ia5String::new("spiffe://mesh.example/ns/prod/sa/one").expect("first spiffe"),
                ),
                GeneralName::UniformResourceIdentifier(
                    Ia5String::new("spiffe://mesh.example/ns/prod/sa/two").expect("second spiffe"),
                ),
            ],
            11,
            now_secs,
        );

        let verifier = verifier_from_pems(None, &[("mesh.example", &spiffe_ca.cert_pem)], false);
        assert!(
            verifier
                .verify_client_cert(&dual_leaf, &[], unix_time)
                .is_err(),
            "TLS verifier must reject a leaf carrying two spiffe:// URI SANs"
        );
        assert_eq!(
            verifier.extract_verified_peer(Some(&[dual_leaf]), now),
            None,
            "extract_verified_peer must reject a leaf carrying two spiffe:// URI SANs"
        );
    }

    #[test]
    fn is_spiffe_uri_handles_multibyte_utf8_without_panicking() {
        assert!(is_spiffe_uri("spiffe://mesh.example/a"));
        assert!(is_spiffe_uri("SPIFFE://mesh.example/a"));
        assert!(!is_spiffe_uri("éééééééééé"));
        assert!(!is_spiffe_uri("spiffe:/"));
    }

    fn fixture_tls() -> Tls {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let doc = format!(
            r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8443"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{root}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{root}/fixtures/tls/dev-certificate.pem"
key = "{root}/fixtures/tls/dev-key.pem"
accept_fixture_key = true
"#
        );
        let cfg = crate::config::Config::parse(Path::new("mtls-unit.toml"), &doc)
            .expect("fixture config parses");
        Tls::load(cfg.tls()).expect("fixture TLS loads")
    }

    fn make_temp_dir(label: &str) -> PathBuf {
        use core::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("iam-mtls-unit-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create unit temp dir");
        dir
    }

    #[test]
    fn reload_updates_root_hint_subjects_and_enforces_size_cap_and_multi_file_atomicity() {
        let dir = make_temp_dir("hints-atomic");
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let now = Timestamp::from_millis((now_secs as i64) * 1_000);
        let unix_time = timestamp_to_unix_time(now).expect("unix time");

        let ca1 = mint_ca("General Root Alpha", 21, now_secs);
        let ca2 = mint_ca("General Root Beta", 22, now_secs);
        let spiffe_a = mint_ca("SPIFFE Alpha Root", 23, now_secs);
        let spiffe_b = mint_ca("SPIFFE Beta Root", 24, now_secs);

        let leaf_ca1 = mint_leaf(
            &ca1,
            "svc-a",
            vec![GeneralName::DnsName(
                Ia5String::new("svc-a.example").expect("dns"),
            )],
            31,
            now_secs,
        );
        let leaf_ca2 = mint_leaf(
            &ca2,
            "svc-b",
            vec![GeneralName::DnsName(
                Ia5String::new("svc-b.example").expect("dns"),
            )],
            32,
            now_secs,
        );
        let svid_a = mint_leaf(
            &spiffe_a,
            "svid-a",
            vec![GeneralName::UniformResourceIdentifier(
                Ia5String::new("spiffe://alpha.example/wl").expect("spiffe"),
            )],
            33,
            now_secs,
        );
        let forged_b_by_a = mint_leaf(
            &spiffe_a,
            "forged-b",
            vec![GeneralName::UniformResourceIdentifier(
                Ia5String::new("spiffe://beta.example/wl").expect("spiffe"),
            )],
            34,
            now_secs,
        );
        let svid_b = mint_leaf(
            &spiffe_b,
            "svid-b",
            vec![GeneralName::UniformResourceIdentifier(
                Ia5String::new("spiffe://beta.example/wl").expect("spiffe"),
            )],
            35,
            now_secs,
        );

        let general_path = dir.join("general.pem");
        let spiffe_a_path = dir.join("spiffe-a.pem");
        let spiffe_b_path = dir.join("spiffe-b.pem");
        fs::write(&general_path, &ca1.cert_pem).expect("write ca1");
        fs::write(&spiffe_a_path, &spiffe_a.cert_pem).expect("write spiffe a");
        fs::write(&spiffe_b_path, &spiffe_b.cert_pem).expect("write spiffe b");

        let mut bundles = BTreeMap::new();
        bundles.insert("alpha.example".to_owned(), spiffe_a_path.clone());
        let trust = MtlsTrust::load(
            fixture_tls(),
            MtlsTrustSpec::new(vec![general_path.clone()], bundles.clone(), false),
        )
        .expect("initial trust loads");

        let before_verifier = trust.verifier_snapshot();
        let before_hints: Vec<Vec<u8>> = before_verifier
            .root_hint_subjects()
            .iter()
            .map(|dn| dn.as_ref().to_vec())
            .collect();
        assert_eq!(before_hints.len(), 2);
        assert!(
            before_verifier
                .verify_client_cert(&leaf_ca1, &[], unix_time)
                .is_ok()
        );
        assert!(
            before_verifier
                .verify_client_cert(&leaf_ca2, &[], unix_time)
                .is_err()
        );

        // Rotate general CA to ca2 and verify root_hint_subjects() changes.
        fs::write(&general_path, &ca2.cert_pem).expect("write ca2");
        let summary = trust.reload().expect("reload succeeds");
        assert_eq!(summary.general_ca_certs, 1);
        assert_eq!(summary.spiffe_ca_certs, 1);
        assert_eq!(summary.spiffe_trust_domains, 1);

        let after_verifier = trust.verifier_snapshot();
        let after_hints: Vec<Vec<u8>> = after_verifier
            .root_hint_subjects()
            .iter()
            .map(|dn| dn.as_ref().to_vec())
            .collect();
        assert_eq!(after_hints.len(), 2);
        assert_ne!(before_hints, after_hints, "CA hint DNs must change");
        assert!(
            after_verifier
                .verify_client_cert(&leaf_ca1, &[], unix_time)
                .is_err()
        );
        assert!(
            after_verifier
                .verify_client_cert(&leaf_ca2, &[], unix_time)
                .is_ok()
        );

        // Multi-file atomic failure: valid general CA + corrupt SPIFFE bundle
        // must fail closed and retain prior snapshot untouched.
        fs::write(&general_path, &ca1.cert_pem).expect("write ca1 again");
        fs::write(&spiffe_a_path, "not valid pem").expect("corrupt spiffe a");
        assert!(trust.reload().is_err(), "corrupt second file must fail");
        let retained = trust.verifier_snapshot();
        assert!(
            retained
                .verify_client_cert(&leaf_ca2, &[], unix_time)
                .is_ok(),
            "prior general CA2 must stay active after failed multi-file reload"
        );
        assert!(
            retained.verify_client_cert(&svid_a, &[], unix_time).is_ok(),
            "prior SPIFFE alpha bundle must stay active after failed reload"
        );

        // Oversized bundle exceeding MAX_CA_BUNDLE_BYTES fails closed.
        let oversized = vec![b'A'; MAX_CA_BUNDLE_BYTES + 16];
        fs::write(&spiffe_a_path, oversized).expect("write oversized bundle");
        let cap_err = trust
            .reload()
            .expect_err("oversized bundle must fail closed")
            .to_string();
        assert!(cap_err.contains("exceeds maximum size"), "{cap_err}");

        // Restore valid spiffe_a and add beta.example via reload_with_spec.
        fs::write(&general_path, &ca2.cert_pem).expect("restore ca2");
        fs::write(&spiffe_a_path, &spiffe_a.cert_pem).expect("restore spiffe a");
        bundles.insert("beta.example".to_owned(), spiffe_b_path.clone());
        let added = trust
            .reload_with_spec(MtlsTrustSpec::new(
                vec![general_path.clone()],
                bundles.clone(),
                false,
            ))
            .expect("adding beta domain succeeds");
        assert_eq!(added.spiffe_trust_domains, 2);
        assert_eq!(added.spiffe_ca_certs, 2);
        assert_eq!(trust.current_paths().len(), 3);

        let dual_verifier = trust.verifier_snapshot();
        assert!(
            dual_verifier
                .verify_client_cert(&svid_a, &[], unix_time)
                .is_ok()
        );
        assert!(
            dual_verifier
                .verify_client_cert(&svid_b, &[], unix_time)
                .is_ok()
        );
        assert!(
            dual_verifier
                .verify_client_cert(&forged_b_by_a, &[], unix_time)
                .is_err(),
            "cross-domain SPIFFE isolation must hold across reload"
        );

        // Remove alpha.example via reload_with_spec.
        bundles.remove("alpha.example");
        let removed = trust
            .reload_with_spec(MtlsTrustSpec::new(vec![general_path], bundles, false))
            .expect("removing alpha domain succeeds");
        assert_eq!(removed.spiffe_trust_domains, 1);
        assert_eq!(trust.current_paths().len(), 2);

        let final_verifier = trust.verifier_snapshot();
        assert!(
            final_verifier
                .verify_client_cert(&svid_a, &[], unix_time)
                .is_err(),
            "removed alpha.example domain must fail closed"
        );
        assert!(
            final_verifier
                .verify_client_cert(&svid_b, &[], unix_time)
                .is_ok()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_reload_and_snapshot_readers_observe_consistent_generations() {
        use std::sync::Barrier;

        let dir = make_temp_dir("concurrent");
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let now = Timestamp::from_millis((now_secs as i64) * 1_000);
        let unix_time = timestamp_to_unix_time(now).expect("unix time");

        let ca1 = mint_ca("Concurrent CA 1", 41, now_secs);
        let ca2 = mint_ca("Concurrent CA 2", 42, now_secs);
        let leaf1 = mint_leaf(&ca1, "client-1", Vec::new(), 43, now_secs);
        let leaf2 = mint_leaf(&ca2, "client-2", Vec::new(), 44, now_secs);

        let path1 = dir.join("ca1.pem");
        let path2 = dir.join("ca2.pem");
        fs::write(&path1, &ca1.cert_pem).expect("write ca1");
        fs::write(&path2, &ca2.cert_pem).expect("write ca2");

        let spec1 = MtlsTrustSpec::new(vec![path1], BTreeMap::new(), false);
        let spec2 = MtlsTrustSpec::new(vec![path2], BTreeMap::new(), false);
        let trust = MtlsTrust::load(fixture_tls(), spec1.clone()).expect("initial load");
        let barrier = Barrier::new(4);

        std::thread::scope(|scope| {
            for writer_idx in 0..2 {
                let trust = trust.clone();
                let spec_a = spec1.clone();
                let spec_b = spec2.clone();
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    for round in 0..15 {
                        let next = if (round + writer_idx) % 2 == 0 {
                            spec_a.clone()
                        } else {
                            spec_b.clone()
                        };
                        let summary = trust
                            .reload_with_spec(next)
                            .expect("concurrent reload succeeds");
                        assert_eq!(summary.general_ca_certs, 1);
                    }
                });
            }

            for _ in 0..2 {
                let trust = trust.clone();
                let leaf1 = &leaf1;
                let leaf2 = &leaf2;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..40 {
                        let verifier = trust.verifier_snapshot();
                        let ok1 = verifier.verify_client_cert(leaf1, &[], unix_time).is_ok();
                        let ok2 = verifier.verify_client_cert(leaf2, &[], unix_time).is_ok();
                        assert!(
                            ok1 ^ ok2,
                            "every snapshot must match exactly one CA generation"
                        );
                    }
                });
            }
        });

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_client_leaf_rejects_duplicate_x509_extension_oids() {
        struct DuplicateExtProfile {
            issuer: Name,
            subject: Name,
            dup_kind: u8,
        }

        impl BuilderProfile for DuplicateExtProfile {
            fn get_issuer(&self, _subject: &Name) -> Name {
                self.issuer.clone()
            }
            fn get_subject(&self) -> Name {
                self.subject.clone()
            }
            fn build_extensions(
                &self,
                _spk: SubjectPublicKeyInfoRef<'_>,
                _ipk: SubjectPublicKeyInfoRef<'_>,
                tbs: &TbsCertificate,
            ) -> Result<Vec<Extension>, BuilderError> {
                let mut exts = Vec::new();
                push_ext(
                    &mut exts,
                    tbs.subject(),
                    &BasicConstraints {
                        ca: false,
                        path_len_constraint: None,
                    },
                )?;
                if self.dup_kind == 0 {
                    push_ext(
                        &mut exts,
                        tbs.subject(),
                        &BasicConstraints {
                            ca: false,
                            path_len_constraint: None,
                        },
                    )?;
                }
                push_ext(
                    &mut exts,
                    tbs.subject(),
                    &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
                )?;
                if self.dup_kind == 1 {
                    push_ext(
                        &mut exts,
                        tbs.subject(),
                        &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
                    )?;
                }
                push_ext(
                    &mut exts,
                    tbs.subject(),
                    &SubjectAltName(vec![GeneralName::DnsName(
                        Ia5String::new("dup.example.test").expect("dns"),
                    )]),
                )?;
                if self.dup_kind == 2 {
                    push_ext(
                        &mut exts,
                        tbs.subject(),
                        &SubjectAltName(vec![GeneralName::DnsName(
                            Ia5String::new("dup2.example.test").expect("dns"),
                        )]),
                    )?;
                }
                Ok(exts)
            }
        }

        let now_secs = 1_780_000_000_u64;
        let now = Timestamp::from_millis((now_secs as i64) * 1_000);
        let ca = mint_ca("DupExt CA", 71, now_secs);
        let leaf_key = p256_key(72);
        let leaf_spki =
            SubjectPublicKeyInfoOwned::from_key(leaf_key.verifying_key()).expect("spki");

        for dup_kind in 0..=2 {
            let profile = DuplicateExtProfile {
                issuer: ca.subject.clone(),
                subject: Name::from_str("CN=dup-leaf").expect("dn"),
                dup_kind,
            };
            let builder = CertificateBuilder::new(
                profile,
                SerialNumber::from(100_u32 + u32::from(dup_kind)),
                validity_around(now_secs),
                leaf_spki.clone(),
            )
            .expect("cert builder");
            let cert: Certificate = builder
                .build::<_, p256::ecdsa::DerSignature>(&ca.key)
                .expect("sign cert");
            let der = cert.to_der().expect("encode der");
            let err = extract_presented_client_cert(&der, now, true, None)
                .expect_err("duplicate extension OID must be rejected");
            assert_eq!(err, MtlsCertError::MalformedExtensions);
        }
    }

    #[test]
    fn mtls_trust_updates_loaded_fingerprints_atomically_on_commit() {
        let dir = make_temp_dir("fingerprints");
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let ca1 = mint_ca("FP CA 1", 81, now_secs);
        let ca2 = mint_ca("FP CA 2", 82, now_secs);
        let bundle = dir.join("bundle.pem");
        fs::write(&bundle, &ca1.cert_pem).expect("write ca1");

        let spec = MtlsTrustSpec::new(vec![bundle.clone()], BTreeMap::new(), false);
        let trust = MtlsTrust::load(fixture_tls(), spec).expect("initial load");
        let fp_initial = trust.last_loaded_fingerprints();
        assert_eq!(
            fp_initial,
            read_file_fingerprints(std::slice::from_ref(&bundle))
        );

        // Overwrite with a longer two-CA bundle so file length changes deterministically.
        fs::write(&bundle, format!("{}\n{}", ca1.cert_pem, ca2.cert_pem)).expect("write 2 CAs");
        let fp_after_write = read_file_fingerprints(std::slice::from_ref(&bundle));
        assert_ne!(fp_initial, fp_after_write);

        // Staging and dropping without commit keeps previous fingerprints intact.
        {
            let staged = trust.begin_reload().expect("stage reload");
            drop(staged);
        }
        assert_eq!(trust.last_loaded_fingerprints(), fp_initial);

        // Committing updates last_loaded_fingerprints atomically so pollers see no drift.
        let summary = trust.begin_reload().expect("stage reload").commit();
        assert_eq!(summary.general_ca_certs, 2);
        assert_eq!(trust.last_loaded_fingerprints(), fp_after_write);

        let _ = fs::remove_dir_all(&dir);
    }
}
