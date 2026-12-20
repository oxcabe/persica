//! Embedded pure-Rust local PKI (`tls.mode = "internal"`).
//!
//! Manages a persistent local Root CA inside an owner-only (`0700`) directory
//! and automatically mints and renews short-lived leaf certificates (`P-256` or
//! `P-384`) for the exact host derived from `server.issuer`.
//!
//! # Security invariant
//!
//! Never modifies operating system or browser trust stores. Persists private
//! keys (`ca-key.pem` and `leaf-key.pem`) atomically at mode `0600`, exports
//! only the public Root CA certificate (`ca-cert.pem`, mode `0644`) for
//! explicit operator trust (`--cacert`), restricts leaf Subject Alternative
//! Names strictly to the configured `server.issuer` host, and signs every leaf
//! with `BasicConstraints { ca: false }` and `ExtendedKeyUsage: serverAuth`.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr};
use core::str::FromStr as _;
use core::time::Duration;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use carozo::{Issuer, Timestamp, parse_absolute_uri};
use carozo_crypto::sha256;
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, LineEnding};
use p384::ecdsa::SigningKey as P384SigningKey;
use x509_cert::TbsCertificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder as _, CertificateBuilder, Error as BuilderError};
use x509_cert::der::asn1::{Ia5String, OctetString};
use x509_cert::der::oid::db::rfc5280::{ID_CE_SUBJECT_ALT_NAME, ID_KP_SERVER_AUTH};
use x509_cert::der::{Decode as _, DecodePem as _, Encode as _, EncodePem as _};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};
use zeroize::Zeroizing;

use crate::certificate::{CertificateError, CertificatePair};
use crate::config::{InternalTlsConfig, TlsKeyType};
use crate::file_mode::PrivateFile;
use crate::secret_file::{
    SecretFileError, ensure_private_dir, write_public_file_atomic, write_secret_file_atomic,
};

/// Lifetime of the persisted local Root CA, in seconds (10 years).
const ROOT_CA_LIFETIME_SECS: u64 = 10 * 365 * 86_400;

/// Clock-skew backdate applied to Root CA `notBefore`, in seconds (5 minutes).
const ROOT_CA_BACKDATE_SECS: u64 = 300;

/// Maximum clock-skew backdate applied to leaf `notBefore`, in seconds (60 seconds).
const LEAF_MAX_BACKDATE_SECS: u64 = 60;

/// Common Name assigned to the embedded local Root CA.
const ROOT_CA_SUBJECT: &str = "CN=persica local CA";

/// Host identity extracted from `server.issuer` for leaf SAN generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssuerHost {
    /// Lowercase DNS name (including `localhost`).
    Dns(String),
    /// Parsed IPv4 or IPv6 address literal.
    Ip(IpAddr),
}

impl IssuerHost {
    /// Extracts the host portion from a validated root `https://` [`Issuer`].
    ///
    /// # Errors
    ///
    /// Returns [`InternalTlsError::InvalidIssuerHost`] if the authority cannot
    /// be extracted.
    pub fn from_issuer(issuer: &Issuer) -> Result<Self, InternalTlsError> {
        let parsed =
            parse_absolute_uri(issuer.as_str()).map_err(|_| InternalTlsError::InvalidIssuerHost)?;
        if parsed.scheme() != "https" {
            return Err(InternalTlsError::InvalidIssuerHost);
        }
        if let Some(ipv6) = parsed.ipv6() {
            return Ok(IssuerHost::Ip(IpAddr::V6(ipv6)));
        }
        let host = parsed.host();
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(IssuerHost::Ip(ip));
        }
        Ok(IssuerHost::Dns(host.to_ascii_lowercase()))
    }

    /// Returns the Common Name value used for the leaf certificate subject.
    fn common_name(&self) -> String {
        match self {
            IssuerHost::Dns(name) => name.clone(),
            IssuerHost::Ip(ip) => ip.to_string(),
        }
    }

    /// Builds the Subject Alternative Name entries for this host.
    ///
    /// For loopback issuers (`localhost` or `127.0.0.1`), includes both
    /// `DNS:localhost` and `IP:127.0.0.1` so local browser passkeys and
    /// loopback `curl` checks work seamlessly against one leaf certificate.
    fn san_entries(&self) -> Result<Vec<GeneralName>, BuilderError> {
        match self {
            IssuerHost::Dns(name) if name == "localhost" => Ok(vec![
                GeneralName::DnsName(Ia5String::new("localhost")?),
                GeneralName::from(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ]),
            IssuerHost::Ip(ip) if *ip == IpAddr::V4(Ipv4Addr::LOCALHOST) => Ok(vec![
                GeneralName::DnsName(Ia5String::new("localhost")?),
                GeneralName::from(*ip),
            ]),
            IssuerHost::Ip(ip) if ip.is_loopback() => Ok(vec![
                GeneralName::DnsName(Ia5String::new("localhost")?),
                GeneralName::from(*ip),
            ]),
            IssuerHost::Ip(ip) => Ok(vec![GeneralName::from(*ip)]),
            IssuerHost::Dns(name) => Ok(vec![GeneralName::DnsName(Ia5String::new(name)?)]),
        }
    }
}

/// Failure returned by the embedded local PKI manager.
///
/// # Security invariant
///
/// Diagnostics never include private key bytes.
#[derive(Debug)]
pub enum InternalTlsError {
    /// Failed to extract a valid DNS or IP host from `server.issuer`.
    InvalidIssuerHost,
    /// Filesystem or mode-`0600`/`0700` storage error.
    Storage(SecretFileError),
    /// Operating system entropy failed.
    Entropy,
    /// Reading an existing CA or leaf file failed.
    ReadCa(String),
    /// X.509 certificate generation or PEM encoding failed.
    Build(String),
    /// Validating the generated or loaded leaf pair failed.
    Pair(CertificateError),
}

impl fmt::Display for InternalTlsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InternalTlsError::InvalidIssuerHost => {
                write!(
                    formatter,
                    "cannot extract a valid TLS host from server.issuer"
                )
            }
            InternalTlsError::Storage(error) => write!(formatter, "{error}"),
            InternalTlsError::Entropy => {
                write!(formatter, "operating system entropy generation failed")
            }
            InternalTlsError::ReadCa(message) => {
                write!(formatter, "failed to load local internal CA: {message}")
            }
            InternalTlsError::Build(message) => {
                write!(
                    formatter,
                    "failed to build internal TLS certificate: {message}"
                )
            }
            InternalTlsError::Pair(error) => write!(formatter, "{error}"),
        }
    }
}

impl Error for InternalTlsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            InternalTlsError::Storage(error) => Some(error),
            InternalTlsError::Pair(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SecretFileError> for InternalTlsError {
    fn from(error: SecretFileError) -> Self {
        Self::Storage(error)
    }
}

impl From<CertificateError> for InternalTlsError {
    fn from(error: CertificateError) -> Self {
        Self::Pair(error)
    }
}

/// Persistent embedded local PKI owning one local Root CA and issuing
/// short-lived leaves for one `server.issuer` host.
///
/// # Security invariant
///
/// Stores the Root CA private key in `ca-key.pem` at mode `0600`, validates
/// mode `0600` whenever reloading an existing CA key, and never modifies host
/// trust stores.
pub struct InternalPki {
    storage_dir: PathBuf,
    ca_cert_path: PathBuf,
    leaf_cert_path: PathBuf,
    leaf_key_path: PathBuf,
    host: IssuerHost,
    leaf_lifetime: Duration,
    key_type: TlsKeyType,
    ca_key: P256SigningKey,
    ca_cert_pem: String,
    ca_ski: [u8; 20],
    rotate_lock: Mutex<()>,
}

impl fmt::Debug for InternalPki {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InternalPki")
            .field("storage_dir", &self.storage_dir)
            .field("host", &self.host)
            .field("leaf_lifetime", &self.leaf_lifetime)
            .field("key_type", &self.key_type)
            .finish_non_exhaustive()
    }
}

impl InternalPki {
    /// Initializes or loads the local Root CA inside `config.storage_dir()` and
    /// returns the manager alongside a valid leaf [`CertificatePair`].
    ///
    /// Reuses an existing valid `leaf-cert.pem` + `leaf-key.pem` if it was
    /// signed within the renewal threshold; otherwise mints and persists a
    /// fresh leaf immediately.
    ///
    /// # Errors
    ///
    /// Returns [`InternalTlsError`] when `storage_dir` grants shared
    /// permissions, an existing CA key has shared permissions or is corrupted,
    /// entropy fails, or certificate generation fails.
    pub fn load_or_init(
        config: &InternalTlsConfig,
        issuer: &Issuer,
        now: Timestamp,
    ) -> Result<(Self, CertificatePair), InternalTlsError> {
        let host = IssuerHost::from_issuer(issuer)?;
        ensure_private_dir(config.storage_dir())?;

        let ca_cert_path = config.storage_dir().join("ca-cert.pem");
        let ca_key_path = config.storage_dir().join("ca-key.pem");
        let leaf_cert_path = config.storage_dir().join("leaf-cert.pem");
        let leaf_key_path = config.storage_dir().join("leaf-key.pem");

        let (ca_key, ca_cert_pem, ca_ski) = if ca_cert_path.exists() && ca_key_path.exists() {
            load_existing_ca(&ca_cert_path, &ca_key_path)?
        } else {
            let (key, cert_pem, ski) = mint_root_ca(now)?;
            let key_pem = key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| InternalTlsError::Build(e.to_string()))?;
            write_secret_file_atomic(&ca_key_path, key_pem.as_bytes())?;
            write_public_file_atomic(&ca_cert_path, cert_pem.as_bytes())?;
            (key, cert_pem, ski)
        };

        let pki = Self {
            storage_dir: config.storage_dir().to_path_buf(),
            ca_cert_path,
            leaf_cert_path,
            leaf_key_path,
            host,
            leaf_lifetime: config.leaf_lifetime(),
            key_type: config.key_type(),
            ca_key,
            ca_cert_pem,
            ca_ski,
            rotate_lock: Mutex::new(()),
        };

        // Reuse existing leaf if present, valid, and not yet due for renewal.
        if let Some(pair) = pki.try_load_reusable_leaf(now) {
            return Ok((pki, pair));
        }

        let pair = pki.rotate_leaf(now)?;
        Ok((pki, pair))
    }

    /// Returns the filesystem path of the exported local Root CA PEM file.
    #[must_use]
    pub fn ca_cert_path(&self) -> &Path {
        &self.ca_cert_path
    }

    /// Returns the filesystem path of the active leaf private key PEM file.
    #[must_use]
    pub fn leaf_key_path(&self) -> &Path {
        &self.leaf_key_path
    }

    /// Returns the configured leaf validity lifetime.
    #[must_use]
    pub const fn leaf_lifetime(&self) -> Duration {
        self.leaf_lifetime
    }

    /// Reports whether a leaf expiring at `not_after` should be renewed at
    /// `now` (renew once 2/3 of `leaf_lifetime` has elapsed, leaving 1/3
    /// remaining).
    #[must_use]
    pub fn needs_renewal(&self, not_after: Timestamp, now: Timestamp) -> bool {
        let remaining_ms = not_after.as_millis().saturating_sub(now.as_millis());
        let threshold_ms = i64::try_from(self.leaf_lifetime.as_millis() / 3).unwrap_or(i64::MAX);
        remaining_ms <= threshold_ms
    }

    /// Computes how long the renewal loop should sleep before re-checking
    /// renewal for a leaf expiring at `not_after`.
    #[must_use]
    pub fn next_check_delay(&self, not_after: Timestamp, now: Timestamp) -> Duration {
        let remaining_ms = not_after.as_millis().saturating_sub(now.as_millis());
        let threshold_ms = i64::try_from(self.leaf_lifetime.as_millis() / 3).unwrap_or(i64::MAX);
        if remaining_ms <= threshold_ms {
            return Duration::from_secs(1);
        }
        let until_renew_ms = remaining_ms.saturating_sub(threshold_ms);
        let secs = u64::try_from(until_renew_ms / 1_000).unwrap_or(1);
        Duration::from_secs(secs.clamp(1, 3_600))
    }

    /// Mints a brand-new leaf key and certificate signed by the persisted local
    /// Root CA, persists `leaf-key.pem` (`0600`) and `leaf-cert.pem` (`0644`)
    /// atomically, and returns the validated [`CertificatePair`].
    ///
    /// # Errors
    ///
    /// Returns [`InternalTlsError`] when entropy, X.509 signing, filesystem
    /// persistence, or pair validation fails.
    pub fn rotate_leaf(&self, now: Timestamp) -> Result<CertificatePair, InternalTlsError> {
        let _guard = self
            .rotate_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (leaf_cert_pem, leaf_key_pem) = match self.key_type {
            TlsKeyType::P256 => {
                let leaf_key = generate_p256_key()?;
                let spki = SubjectPublicKeyInfo::from_key(leaf_key.verifying_key())
                    .map_err(|e| InternalTlsError::Build(e.to_string()))?;
                let cert_pem = self.sign_leaf_cert(spki, now)?;
                let key_pem = leaf_key
                    .to_pkcs8_pem(LineEnding::LF)
                    .map_err(|e| InternalTlsError::Build(e.to_string()))?;
                (cert_pem, Zeroizing::new(key_pem.as_str().to_owned()))
            }
            TlsKeyType::P384 => {
                let leaf_key = generate_p384_key()?;
                let spki = SubjectPublicKeyInfo::from_key(leaf_key.verifying_key())
                    .map_err(|e| InternalTlsError::Build(e.to_string()))?;
                let cert_pem = self.sign_leaf_cert(spki, now)?;
                let key_pem = leaf_key
                    .to_pkcs8_pem(LineEnding::LF)
                    .map_err(|e| InternalTlsError::Build(e.to_string()))?;
                (cert_pem, Zeroizing::new(key_pem.as_str().to_owned()))
            }
        };

        let mut chain_pem = String::with_capacity(leaf_cert_pem.len() + self.ca_cert_pem.len() + 1);
        chain_pem.push_str(&leaf_cert_pem);
        if !chain_pem.ends_with('\n') {
            chain_pem.push('\n');
        }
        chain_pem.push_str(&self.ca_cert_pem);

        let pair =
            CertificatePair::from_pem_at(&self.leaf_cert_path, &chain_pem, &leaf_key_pem, now)?;
        write_secret_file_atomic(&self.leaf_key_path, leaf_key_pem.as_bytes())?;
        write_public_file_atomic(&self.leaf_cert_path, chain_pem.as_bytes())?;
        Ok(pair)
    }

    fn try_load_reusable_leaf(&self, now: Timestamp) -> Option<CertificatePair> {
        if !self.leaf_cert_path.exists() || !self.leaf_key_path.exists() {
            return None;
        }
        let cert_pem = fs::read_to_string(&self.leaf_cert_path).ok()?;
        let key_file = PrivateFile::open(&self.leaf_key_path).ok()?;
        key_file.refuse_shared_mode(false).ok()?;
        let expected_spki: SubjectPublicKeyInfoOwned = match self.key_type {
            TlsKeyType::P256 => {
                let key = P256SigningKey::from_pkcs8_pem(key_file.document()).ok()?;
                SubjectPublicKeyInfo::from_key(key.verifying_key()).ok()?
            }
            TlsKeyType::P384 => {
                let key = P384SigningKey::from_pkcs8_pem(key_file.document()).ok()?;
                SubjectPublicKeyInfo::from_key(key.verifying_key()).ok()?
            }
        };
        let expected_spki_der = expected_spki.to_der().ok()?;
        let pair =
            CertificatePair::from_pem_at(&self.leaf_cert_path, &cert_pem, key_file.document(), now)
                .ok()?;
        if self.needs_renewal(pair.metadata().not_after(), now) {
            return None;
        }
        // Verify the cached chain ends with our current Root CA certificate.
        if !cert_pem.contains(self.ca_cert_pem.trim()) {
            return None;
        }
        // Verify the leaf SPKI matches the cached key and its SAN matches self.host.
        let leaf_cert = x509_cert::Certificate::from_der(pair.chain().first()?.as_ref()).ok()?;
        let cert_spki_der = leaf_cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .ok()?;
        if cert_spki_der != expected_spki_der {
            return None;
        }
        if !leaf_cert_matches_host(&leaf_cert, &self.host) {
            return None;
        }
        Some(pair)
    }

    fn sign_leaf_cert(
        &self,
        subject_spki: SubjectPublicKeyInfoOwned,
        now: Timestamp,
    ) -> Result<String, InternalTlsError> {
        let now_secs = u64::try_from(now.as_millis() / 1_000)
            .map_err(|_| InternalTlsError::Build("timestamp precedes Unix epoch".to_owned()))?;
        let backdate = (self.leaf_lifetime.as_secs() / 4).min(LEAF_MAX_BACKDATE_SECS);
        let not_before_time = system_time_from_secs(now_secs.saturating_sub(backdate))?;
        let not_after_time =
            system_time_from_secs(now_secs.saturating_add(self.leaf_lifetime.as_secs()))?;
        let validity = Validity::new(not_before_time, not_after_time);
        let serial = random_serial()?;
        let subject = Name::from_str(&format!("CN={}", self.host.common_name()))
            .map_err(|e| InternalTlsError::Build(e.to_string()))?;
        let issuer =
            Name::from_str(ROOT_CA_SUBJECT).map_err(|e| InternalTlsError::Build(e.to_string()))?;
        let profile = InternalLeafProfile {
            issuer,
            subject,
            host: self.host.clone(),
            ca_ski: self.ca_ski,
        };
        let cert = CertificateBuilder::new(profile, serial, validity, subject_spki)
            .map_err(|e| InternalTlsError::Build(e.to_string()))?
            .build::<_, p256::ecdsa::DerSignature>(&self.ca_key)
            .map_err(|e| InternalTlsError::Build(e.to_string()))?;
        cert.to_pem(LineEnding::LF)
            .map_err(|e| InternalTlsError::Build(e.to_string()))
    }
}

fn load_existing_ca(
    ca_cert_path: &Path,
    ca_key_path: &Path,
) -> Result<(P256SigningKey, String, [u8; 20]), InternalTlsError> {
    let key_file = PrivateFile::open(ca_key_path).map_err(|e| match e {
        crate::file_mode::ReadError::Missing => {
            InternalTlsError::ReadCa("ca-key.pem does not exist".to_owned())
        }
        crate::file_mode::ReadError::Unreadable(source) => {
            InternalTlsError::ReadCa(source.to_string())
        }
    })?;
    key_file
        .refuse_shared_mode(false)
        .map_err(|_| InternalTlsError::ReadCa("ca-key.pem must have mode 0600".to_owned()))?;
    let ca_key = P256SigningKey::from_pkcs8_pem(key_file.document()).map_err(|_| {
        InternalTlsError::ReadCa("ca-key.pem is not a valid P-256 PKCS#8 key".to_owned())
    })?;
    let ca_cert_pem =
        fs::read_to_string(ca_cert_path).map_err(|e| InternalTlsError::ReadCa(e.to_string()))?;
    let parsed_cert = x509_cert::Certificate::from_pem(&ca_cert_pem)
        .map_err(|e| InternalTlsError::ReadCa(e.to_string()))?;
    let spki = SubjectPublicKeyInfo::from_key(ca_key.verifying_key())
        .map_err(|e| InternalTlsError::Build(e.to_string()))?;
    if parsed_cert.tbs_certificate().subject_public_key_info() != &spki {
        return Err(InternalTlsError::ReadCa(
            "ca-cert.pem public key does not match ca-key.pem".to_owned(),
        ));
    }
    let ski = compute_ski(&spki);
    Ok((ca_key, ca_cert_pem, ski))
}

/// Checks that `cert` carries a `SubjectAltName` extension matching `host`.
fn leaf_cert_matches_host(cert: &x509_cert::Certificate, host: &IssuerHost) -> bool {
    let extensions = cert.tbs_certificate().extensions();
    let Some(exts) = extensions.as_ref() else {
        return false;
    };
    let Some(san_ext) = exts
        .iter()
        .find(|ext| ext.extn_id == ID_CE_SUBJECT_ALT_NAME)
    else {
        return false;
    };
    let Ok(san) = SubjectAltName::from_der(san_ext.extn_value.as_bytes()) else {
        return false;
    };
    san.0.iter().any(|name| match (host, name) {
        (IssuerHost::Dns(expected), GeneralName::DnsName(actual)) => {
            actual.as_str().eq_ignore_ascii_case(expected)
        }
        (IssuerHost::Ip(IpAddr::V4(expected)), GeneralName::IpAddress(actual)) => {
            actual.as_bytes() == expected.octets()
        }
        (IssuerHost::Ip(IpAddr::V6(expected)), GeneralName::IpAddress(actual)) => {
            actual.as_bytes() == expected.octets()
        }
        _ => false,
    })
}

fn mint_root_ca(now: Timestamp) -> Result<(P256SigningKey, String, [u8; 20]), InternalTlsError> {
    let ca_key = generate_p256_key()?;
    let spki = SubjectPublicKeyInfo::from_key(ca_key.verifying_key())
        .map_err(|e| InternalTlsError::Build(e.to_string()))?;
    let ski = compute_ski(&spki);

    let now_secs = u64::try_from(now.as_millis() / 1_000)
        .map_err(|_| InternalTlsError::Build("timestamp precedes Unix epoch".to_owned()))?;
    let not_before = system_time_from_secs(now_secs.saturating_sub(ROOT_CA_BACKDATE_SECS))?;
    let not_after = system_time_from_secs(now_secs.saturating_add(ROOT_CA_LIFETIME_SECS))?;
    let validity = Validity::new(not_before, not_after);
    let serial = random_serial()?;
    let subject =
        Name::from_str(ROOT_CA_SUBJECT).map_err(|e| InternalTlsError::Build(e.to_string()))?;
    let profile = RootCaProfile { subject, ski };
    let cert = CertificateBuilder::new(profile, serial, validity, spki)
        .map_err(|e| InternalTlsError::Build(e.to_string()))?
        .build::<_, p256::ecdsa::DerSignature>(&ca_key)
        .map_err(|e| InternalTlsError::Build(e.to_string()))?;
    let pem = cert
        .to_pem(LineEnding::LF)
        .map_err(|e| InternalTlsError::Build(e.to_string()))?;
    Ok((ca_key, pem, ski))
}

fn compute_ski(spki: &SubjectPublicKeyInfoOwned) -> [u8; 20] {
    let digest = sha256(spki.subject_public_key.raw_bytes());
    let mut ski = [0_u8; 20];
    ski.copy_from_slice(&digest[..20]);
    ski
}

fn system_time_from_secs(secs: u64) -> Result<Time, InternalTlsError> {
    let system_time = UNIX_EPOCH
        .checked_add(Duration::from_secs(secs))
        .ok_or_else(|| InternalTlsError::Build("certificate timestamp overflow".to_owned()))?;
    Time::try_from(system_time).map_err(|e| InternalTlsError::Build(e.to_string()))
}

fn random_serial() -> Result<SerialNumber, InternalTlsError> {
    let mut serial = [0_u8; 16];
    getrandom::fill(&mut serial).map_err(|_| InternalTlsError::Entropy)?;
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    SerialNumber::new(&serial).map_err(|e| InternalTlsError::Build(e.to_string()))
}

fn generate_p256_key() -> Result<P256SigningKey, InternalTlsError> {
    loop {
        let mut scalar = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut *scalar).map_err(|_| InternalTlsError::Entropy)?;
        if let Ok(key) = P256SigningKey::from_slice(&*scalar) {
            return Ok(key);
        }
    }
}

fn generate_p384_key() -> Result<P384SigningKey, InternalTlsError> {
    loop {
        let mut scalar = Zeroizing::new([0_u8; 48]);
        getrandom::fill(&mut *scalar).map_err(|_| InternalTlsError::Entropy)?;
        if let Ok(key) = P384SigningKey::from_slice(&*scalar) {
            return Ok(key);
        }
    }
}

fn push_ext<E>(
    extensions: &mut Vec<Extension>,
    subject: &Name,
    extension: E,
) -> Result<(), BuilderError>
where
    E: ToExtension<Error = x509_cert::der::Error>,
{
    let encoded = extension.to_extension(subject, extensions)?;
    extensions.push(encoded);
    Ok(())
}

struct RootCaProfile {
    subject: Name,
    ski: [u8; 20],
}

impl BuilderProfile for RootCaProfile {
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
        push_ext(
            &mut extensions,
            tbs.subject(),
            &BasicConstraints {
                ca: true,
                path_len_constraint: Some(0),
            },
        )?;
        push_ext(
            &mut extensions,
            tbs.subject(),
            &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
        )?;
        push_ext(
            &mut extensions,
            tbs.subject(),
            &SubjectKeyIdentifier(OctetString::new(self.ski.as_slice())?),
        )?;
        Ok(extensions)
    }
}

struct InternalLeafProfile {
    issuer: Name,
    subject: Name,
    host: IssuerHost,
    ca_ski: [u8; 20],
}

impl BuilderProfile for InternalLeafProfile {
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
        push_ext(
            &mut extensions,
            tbs.subject(),
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        )?;
        push_ext(
            &mut extensions,
            tbs.subject(),
            &KeyUsage(KeyUsages::DigitalSignature.into()),
        )?;
        push_ext(
            &mut extensions,
            tbs.subject(),
            &ExtendedKeyUsage(vec![ID_KP_SERVER_AUTH]),
        )?;
        push_ext(
            &mut extensions,
            tbs.subject(),
            &AuthorityKeyIdentifier {
                key_identifier: Some(OctetString::new(self.ca_ski.as_slice())?),
                authority_cert_issuer: None,
                authority_cert_serial_number: None,
            },
        )?;
        push_ext(
            &mut extensions,
            tbs.subject(),
            &SubjectAltName(self.host.san_entries()?),
        )?;
        Ok(extensions)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;
    use crate::config::Config;
    use crate::tls::Tls;

    fn temp_dir(name: &str) -> PathBuf {
        let mut rnd = [0_u8; 8];
        getrandom::fill(&mut rnd).expect("entropy");
        std::env::temp_dir().join(format!(
            "iam-internal-pki-{name}-{}",
            URL_SAFE_NO_PAD.encode(rnd)
        ))
    }

    fn parse_internal_config(storage_dir: &Path, key_type: &str) -> InternalTlsConfig {
        let doc = format!(
            r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://localhost:8080"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
mode = "internal"
storage_dir = "{dir}"
leaf_lifetime_seconds = 300
key_type = "{key_type}"
"#,
            dir = storage_dir.display(),
        );
        Config::parse(Path::new("internal.toml"), &doc)
            .expect("config parses")
            .tls()
            .as_internal()
            .expect("internal mode")
            .clone()
    }

    #[test]
    fn issuer_host_extracts_dns_ipv4_and_ipv6_hosts() {
        let dns = Issuer::parse("https://Auth.Example.Test:8443").expect("dns");
        assert_eq!(
            IssuerHost::from_issuer(&dns).expect("extract dns"),
            IssuerHost::Dns("auth.example.test".to_owned())
        );
        let ipv4 = Issuer::parse("https://127.0.0.1:8080").expect("ipv4");
        assert_eq!(
            IssuerHost::from_issuer(&ipv4).expect("extract ipv4"),
            IssuerHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        let ipv6 = Issuer::parse("https://[::1]:8080").expect("ipv6");
        assert_eq!(
            IssuerHost::from_issuer(&ipv6).expect("extract ipv6"),
            IssuerHost::Ip("::1".parse().expect("ipv6"))
        );
    }

    #[test]
    fn internal_pki_mints_persists_reuses_and_rotates_leaf_under_persistent_ca() {
        let dir = temp_dir("lifecycle");
        let cfg = parse_internal_config(&dir, "p384");
        let issuer = Issuer::parse("https://localhost:8080").expect("issuer");
        let t0 = Timestamp::from_millis(1_796_000_000_000);

        let (pki_1, pair_1) =
            InternalPki::load_or_init(&cfg, &issuer, t0).expect("initial PKI boot");
        assert_eq!(
            pair_1.chain().len(),
            2,
            "chain carries leaf + local root CA"
        );
        assert_eq!(
            fs::metadata(&dir).expect("dir meta").permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(dir.join("ca-key.pem"))
                .expect("ca key meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(dir.join("leaf-key.pem"))
                .expect("leaf key meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let tls =
            Tls::from_pair(&pair_1, pki_1.leaf_key_path()).expect("Tls accepts internal leaf");
        let fp_1 = tls
            .metadata()
            .expect("active cert")
            .fingerprint_sha256()
            .to_owned();

        // Reloading shortly after reuses both the Root CA and the same leaf.
        let t1 = Timestamp::from_millis(t0.as_millis() + 30_000);
        let (pki_2, pair_2) =
            InternalPki::load_or_init(&cfg, &issuer, t1).expect("warm PKI reload");
        assert_eq!(pair_2.metadata().fingerprint_sha256(), fp_1);

        // Once 2/3 of leaf lifetime elapses (200s of 300s), renewal triggers.
        let t_renew = Timestamp::from_millis(t0.as_millis() + 210_000);
        assert!(pki_2.needs_renewal(pair_2.metadata().not_after(), t_renew));
        let pair_3 = pki_2.rotate_leaf(t_renew).expect("leaf rotates");
        let meta_3 = tls
            .install_pair(&pair_3, pki_2.leaf_key_path())
            .expect("atomic install succeeds");
        assert_ne!(meta_3.fingerprint_sha256(), fp_1);
        assert_eq!(pair_3.chain()[1], pair_1.chain()[1], "Root CA stays stable");

        let _ = fs::remove_dir_all(&dir);
    }
}
