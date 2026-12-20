//! The transport certificate and the private key that it certifies.
//!
//! The adapter owns the two file reads that a TLS listener needs. It reads the
//! certificate chain, parses the leaf certificate validity window and SHA-256
//! fingerprint with a bounded linear ASN.1 DER scanner, reads the key file
//! through one open handle, parses the key as a PKCS#8 `P-256`, `P-384`, or
//! `Ed25519` document, checks the mode of that handle, verifies certificate
//! temporal validity against the supplied instant, and refuses the committed
//! development fixture unless the operator opts in. The parsed pair is a value
//! that [`crate::tls`] turns into a reloadable server configuration, so the
//! core and the cryptographic crate reach no file.
//!
//! # Security invariant
//!
//! The adapter refuses a key file whose mode grants any group or world
//! permission, and it refuses to serve a key that it cannot check the mode of.
//! It refuses the committed development fixture unless the operator sets
//! `tls.accept_fixture_key`, and it decides that by the RFC 7638 thumbprint
//! rather than by the path, because a copy of the file carries the same key at
//! a different path. The mode rule is waived only for that one key, and only
//! when the operator sets the opt-in. Expired or not-yet-valid leaf
//! certificates are refused fail-closed at both startup and live reload. A
//! refusal names the file and the reason, and no refusal renders a byte of key
//! material.

use core::fmt;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};

use carozo::Timestamp;
use carozo_crypto::sha256;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

use crate::composition::system_clock;
use crate::config::{FilesTlsConfig, TlsConfig};
use crate::file_mode::{
    ModeRefusal, PrivateKeyError, ReadError, TlsPublicKey, load_tls_private_key,
    parse_tls_private_key_pem,
};

/// The RFC 7638 thumbprint of the committed development fixture key.
///
/// A test recomputes the value from `fixtures/tls/dev-key.pem`, so a
/// replacement of the file fails the gate until the constant follows it.
///
/// # Security invariant
///
/// The value is the digest of a public key, so it discloses no private
/// material. It identifies the development key and authenticates nothing.
pub const FIXTURE_THUMBPRINT: &str = "FAYBEv_u0khnYEC7FJscaWsiUqEnLevzStDkk4EDCIg";

/// Maximum accepted DER length of a leaf X.509 certificate, in bytes.
///
/// Bounds allocation and scan time on malformed or oversized certificate files.
pub const MAX_CERTIFICATE_DER_BYTES: usize = 65_536;

/// Non-secret metadata extracted from the active leaf X.509 certificate chain.
///
/// # Security invariant
///
/// Carries only public certificate validity timestamps, chain length, and the
/// lowercase hexadecimal SHA-256 digest of the leaf DER bytes, never any
/// private key material or filesystem path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateMetadata {
    /// First instant at which the leaf certificate is valid.
    not_before: Timestamp,
    /// Expiration instant of the leaf certificate.
    not_after: Timestamp,
    /// Lowercase hexadecimal SHA-256 fingerprint of the leaf DER certificate.
    fingerprint_sha256: String,
    /// Number of certificates in the presented PEM chain.
    chain_len: usize,
}

impl CertificateMetadata {
    /// Returns the `notBefore` instant of the leaf certificate.
    #[must_use]
    pub const fn not_before(&self) -> Timestamp {
        self.not_before
    }

    /// Returns the `notAfter` expiration instant of the leaf certificate.
    #[must_use]
    pub const fn not_after(&self) -> Timestamp {
        self.not_after
    }

    /// Returns the lowercase hexadecimal SHA-256 digest of the leaf certificate.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint_sha256
    }

    /// Returns the number of certificates in the presented chain.
    #[must_use]
    pub const fn chain_len(&self) -> usize {
        self.chain_len
    }
}

/// The certificate chain, its extracted metadata, and the private key that
/// serves it.
///
/// # Security invariant
///
/// The private key is held by [`PrivateKeyDer`], whose debug form renders no
/// scalar, and it is the key whose mode and thumbprint the loader checked. The
/// leaf certificate was verified valid at load time.
pub struct CertificatePair {
    /// The chain, with the leaf certificate first.
    chain: Vec<CertificateDer<'static>>,
    /// The private key of the leaf certificate.
    key: PrivateKeyDer<'static>,
    /// The public key that the private key derives.
    public: TlsPublicKey,
    /// Extracted public metadata of the leaf certificate.
    metadata: CertificateMetadata,
}

impl CertificatePair {
    /// Loads the certificate chain and the key that `config` names, verifying
    /// leaf certificate validity against the operating system clock.
    ///
    /// # Error Conditions
    ///
    /// Returns [`CertificateError`] under the same conditions as
    /// [`CertificatePair::load_at`].
    pub fn load(config: &TlsConfig) -> Result<CertificatePair, CertificateError> {
        CertificatePair::load_at(config, system_clock())
    }

    /// Loads the certificate chain and the key that `config` names, verifying
    /// leaf certificate temporal validity against `now`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`CertificateError`] when `config` does not use file-backed TLS
    /// or under the same conditions as [`CertificatePair::load_files_at`].
    pub fn load_at(
        config: &TlsConfig,
        now: Timestamp,
    ) -> Result<CertificatePair, CertificateError> {
        match config {
            TlsConfig::Files(files) => CertificatePair::load_files_at(files, now),
            TlsConfig::Internal(_) | TlsConfig::Acme(_) => Err(CertificateError {
                path: PathBuf::from("tls"),
                detail: Detail::NotFileBacked,
            }),
        }
    }

    /// Loads the certificate chain and the key that `config` names, verifying
    /// leaf certificate temporal validity against `now`.
    ///
    /// The key file is opened once, so the mode that the loader checks and the
    /// document that it parses come from one handle. The parse runs before the
    /// mode check, because the waiver covers the fixture key and the thumbprint
    /// that identifies it needs the parsed key.
    ///
    /// # Security invariant
    ///
    /// The mode rule is waived only when the operator sets
    /// `tls.accept_fixture_key` and the loaded key carries the fixture
    /// thumbprint, so a key that is not the fixture is refused by the mode rule
    /// whatever the setting says. A chain with no certificate, a malformed DER
    /// validity window, a not-yet-valid leaf certificate (`now < notBefore`),
    /// or an expired leaf certificate (`now >= notAfter`) is refused
    /// fail-closed. A refusal carries the path and the reason and no byte of
    /// private key material.
    ///
    /// # Error Conditions
    ///
    /// Returns [`CertificateError`] when either file does not exist or cannot
    /// be read, when the certificate file holds no certificate or a malformed
    /// one, when the leaf certificate validity window cannot be parsed or does
    /// not contain `now`, when the key is not a supported PKCS#8 `P-256`,
    /// `P-384`, or `Ed25519` document, when its mode grants a group or a world
    /// permission, when the platform cannot check the mode, and when the key
    /// is the committed fixture and the configuration does not accept a
    /// development key.
    pub fn load_files_at(
        config: &FilesTlsConfig,
        now: Timestamp,
    ) -> Result<CertificatePair, CertificateError> {
        let cert_path = config.certificate();
        let chain = read_chain(cert_path)?;
        let (not_before, not_after) = validate_leaf_window(cert_path, chain[0].as_ref(), now)?;

        let key_path = config.key();
        let loaded =
            load_tls_private_key(key_path, FIXTURE_THUMBPRINT, config.accept_fixture_key())
                .map_err(|error| CertificateError {
                    path: key_path.to_path_buf(),
                    detail: error.into(),
                })?;

        let metadata = CertificateMetadata {
            not_before,
            not_after,
            fingerprint_sha256: sha256_hex(chain[0].as_ref()),
            chain_len: chain.len(),
        };

        Ok(CertificatePair {
            chain,
            key: PrivateKeyDer::Pkcs8(loaded.der),
            public: loaded.public,
            metadata,
        })
    }

    /// Parses and validates an in-memory PEM certificate chain and PKCS#8
    /// private key pair against `now`.
    ///
    /// Used by managed certificate providers (`internal` local PKI and ACME)
    /// so every certificate enters [`crate::tls::Tls`] through the exact same
    /// DER validity and PKCS#8 key checks as file-backed TLS.
    ///
    /// # Security invariant
    ///
    /// Refuses empty chains, malformed certificates, expired or not-yet-valid
    /// leaves, unsupported key algorithms, and the committed fixture key.
    ///
    /// # Error Conditions
    ///
    /// Returns [`CertificateError`] when PEM decoding, DER validity checking,
    /// or PKCS#8 key decoding fails.
    pub fn from_pem_at(
        label_path: &Path,
        cert_pem: &str,
        key_pem: &str,
        now: Timestamp,
    ) -> Result<CertificatePair, CertificateError> {
        let chain = parse_chain_pem(label_path, cert_pem.as_bytes())?;
        let (not_before, not_after) = validate_leaf_window(label_path, chain[0].as_ref(), now)?;
        let loaded = parse_tls_private_key_pem(key_pem).map_err(|error| CertificateError {
            path: label_path.to_path_buf(),
            detail: error.into(),
        })?;
        if matches!(&loaded.public, TlsPublicKey::P256(_))
            && loaded.public.thumbprint() == FIXTURE_THUMBPRINT
        {
            return Err(CertificateError {
                path: label_path.to_path_buf(),
                detail: Detail::Fixture {
                    thumbprint: FIXTURE_THUMBPRINT,
                },
            });
        }
        let metadata = CertificateMetadata {
            not_before,
            not_after,
            fingerprint_sha256: sha256_hex(chain[0].as_ref()),
            chain_len: chain.len(),
        };
        Ok(CertificatePair {
            chain,
            key: PrivateKeyDer::Pkcs8(loaded.der),
            public: loaded.public,
            metadata,
        })
    }

    /// Returns the certificate chain, with the leaf certificate first.
    ///
    /// # Security invariant
    ///
    /// The chain holds at least one certificate and it is the chain that the
    /// loader read from the configured file, so the listener presents the
    /// certificate that the operator named.
    #[must_use]
    pub fn chain(&self) -> &[CertificateDer<'static>] {
        &self.chain
    }

    /// Returns a copy of the private key, for one configuration build.
    ///
    /// # Security invariant
    ///
    /// The copy is the key that the loader parsed and checked, and every copy
    /// erases its own bytes on drop.
    #[must_use]
    pub fn key(&self) -> PrivateKeyDer<'static> {
        self.key.clone_key()
    }

    /// Returns the public key that the private key derives.
    ///
    /// # Security invariant
    ///
    /// The value carries public material only, so a caller can compare it with
    /// a certificate without reaching the private key.
    #[must_use]
    pub const fn public_key(&self) -> &TlsPublicKey {
        &self.public
    }

    /// Returns the non-secret metadata extracted from the leaf certificate.
    #[must_use]
    pub const fn metadata(&self) -> &CertificateMetadata {
        &self.metadata
    }
}

impl fmt::Debug for CertificatePair {
    /// Writes the certificate count and fingerprint without key material.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CertificatePair")
            .field("certificates", &self.chain.len())
            .field("fingerprint_sha256", &self.metadata.fingerprint_sha256)
            .finish_non_exhaustive()
    }
}

/// Reason a DER-encoded X.509 certificate validity window was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidityError {
    /// Input exceeded [`MAX_CERTIFICATE_DER_BYTES`] or was not valid canonical
    /// DER for an RFC 5280 certificate header and validity sequence.
    Malformed,
    /// `notBefore` was strictly later than `notAfter`.
    Inverted,
}

/// Parses the `(notBefore, notAfter)` validity timestamps of one DER-encoded
/// X.509 certificate using a bounded linear ASN.1 DER scanner.
///
/// # Security invariant
///
/// Performs a single linear pass bounded by [`MAX_CERTIFICATE_DER_BYTES`],
/// rejects indefinite lengths, non-canonical long-form lengths, trailing bytes,
/// invalid calendar dates, and inverted validity windows, and never allocates
/// or panics on attacker-controlled input.
///
/// # Error Conditions
///
/// Returns [`ValidityError::Malformed`] on structural, length, or date errors
/// and [`ValidityError::Inverted`] when `notBefore > notAfter`.
pub fn parse_leaf_validity(der: &[u8]) -> Result<(Timestamp, Timestamp), ValidityError> {
    if der.is_empty() || der.len() > MAX_CERTIFICATE_DER_BYTES {
        return Err(ValidityError::Malformed);
    }

    let (cert_tag, cert_body, cert_rest) = read_der_tlv(der).ok_or(ValidityError::Malformed)?;
    if cert_tag != 0x30 || !cert_rest.is_empty() {
        return Err(ValidityError::Malformed);
    }

    let (tbs_tag, tbs_body, _) = read_der_tlv(cert_body).ok_or(ValidityError::Malformed)?;
    if tbs_tag != 0x30 {
        return Err(ValidityError::Malformed);
    }

    // TBSCertificate ::= SEQUENCE {
    //   version         [0] EXPLICIT Version DEFAULT v1,
    //   serialNumber    CertificateSerialNumber,
    //   signature       AlgorithmIdentifier,
    //   issuer          Name,
    //   validity        Validity,
    //   ...
    // }
    let (first_tag, _, mut cursor) = read_der_tlv(tbs_body).ok_or(ValidityError::Malformed)?;
    let serial_tag = if first_tag == 0xA0 {
        let (tag, _, next) = read_der_tlv(cursor).ok_or(ValidityError::Malformed)?;
        cursor = next;
        tag
    } else {
        first_tag
    };
    if serial_tag != 0x02 {
        return Err(ValidityError::Malformed);
    }

    let (sig_tag, _, cursor) = read_der_tlv(cursor).ok_or(ValidityError::Malformed)?;
    if sig_tag != 0x30 {
        return Err(ValidityError::Malformed);
    }

    let (issuer_tag, _, cursor) = read_der_tlv(cursor).ok_or(ValidityError::Malformed)?;
    if issuer_tag != 0x30 {
        return Err(ValidityError::Malformed);
    }

    let (validity_tag, validity_body, _) = read_der_tlv(cursor).ok_or(ValidityError::Malformed)?;
    if validity_tag != 0x30 {
        return Err(ValidityError::Malformed);
    }

    let (nb_tag, nb_bytes, rest) = read_der_tlv(validity_body).ok_or(ValidityError::Malformed)?;
    let (na_tag, na_bytes, trailing) = read_der_tlv(rest).ok_or(ValidityError::Malformed)?;
    if !trailing.is_empty() {
        return Err(ValidityError::Malformed);
    }

    let not_before = parse_asn1_time(nb_tag, nb_bytes)?;
    let not_after = parse_asn1_time(na_tag, na_bytes)?;
    if not_before.as_millis() > not_after.as_millis() {
        return Err(ValidityError::Inverted);
    }
    Ok((not_before, not_after))
}

/// Reads one canonical DER tag-length-value element from `input`.
fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (header_len, value_len) = if len_byte < 0x80 {
        (2usize, usize::from(len_byte))
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let len_slice = input.get(2..2 + count)?;
        if len_slice[0] == 0 {
            // Non-canonical leading zero in DER length encoding.
            return None;
        }
        let mut value_len = 0usize;
        for &byte in len_slice {
            value_len = value_len.checked_shl(8)?.checked_add(usize::from(byte))?;
        }
        if value_len < 0x80 {
            // Non-canonical long-form length for a value under 128 bytes.
            return None;
        }
        (2 + count, value_len)
    };
    let end = header_len.checked_add(value_len)?;
    let value = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some((tag, value, rest))
}

/// Parses one RFC 5280 DER `UTCTime` (`0x17`) or `GeneralizedTime` (`0x18`).
fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<Timestamp, ValidityError> {
    let (year, tail) = match tag {
        0x17 => {
            if bytes.len() != 13 || bytes[12] != b'Z' {
                return Err(ValidityError::Malformed);
            }
            let yy = parse_digits(&bytes[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &bytes[2..12])
        }
        0x18 => {
            if bytes.len() != 15 || bytes[14] != b'Z' {
                return Err(ValidityError::Malformed);
            }
            let year = parse_digits(&bytes[0..4])?;
            if year < 1950 {
                return Err(ValidityError::Malformed);
            }
            (year, &bytes[4..14])
        }
        _ => return Err(ValidityError::Malformed),
    };

    let month = parse_digits(&tail[0..2])?;
    let day = parse_digits(&tail[2..4])?;
    let hour = parse_digits(&tail[4..6])?;
    let minute = parse_digits(&tail[6..8])?;
    let second = parse_digits(&tail[8..10])?;

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(ValidityError::Malformed);
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(ValidityError::Malformed);
    }

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(hour * 3_600 + minute * 60 + second))
        .ok_or(ValidityError::Malformed)?;
    let millis = secs.checked_mul(1_000).ok_or(ValidityError::Malformed)?;
    Ok(Timestamp::from_millis(millis))
}

fn parse_digits(bytes: &[u8]) -> Result<i64, ValidityError> {
    let mut acc: i64 = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return Err(ValidityError::Malformed);
        }
        acc = acc * 10 + i64::from(byte - b'0');
    }
    Ok(acc)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Converts a proleptic Gregorian UTC date to days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// Reads the certificate chain from `path`.
///
/// # Security invariant
///
/// The function accepts only the certificate blocks of the file, so a private
/// key that a file carries by mistake is never presented as a certificate. A
/// file with no certificate block is refused rather than treated as an empty
/// chain.
fn read_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, CertificateError> {
    let document = std::fs::read(path).map_err(|source| CertificateError {
        path: path.to_path_buf(),
        detail: ReadError::from_io(source).into(),
    })?;
    parse_chain_pem(path, &document)
}

/// Parses one or more PEM certificates from `document`.
fn parse_chain_pem(
    path: &Path,
    document: &[u8],
) -> Result<Vec<CertificateDer<'static>>, CertificateError> {
    let chain = CertificateDer::pem_slice_iter(document)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CertificateError {
            path: path.to_path_buf(),
            detail: Detail::MalformedCertificate,
        })?;
    if chain.is_empty() {
        return Err(CertificateError {
            path: path.to_path_buf(),
            detail: Detail::NoCertificate,
        });
    }
    Ok(chain)
}

/// Validates that `leaf_der` has a well-formed RFC 5280 validity window
/// containing `now`.
fn validate_leaf_window(
    path: &Path,
    leaf_der: &[u8],
    now: Timestamp,
) -> Result<(Timestamp, Timestamp), CertificateError> {
    let (not_before, not_after) = parse_leaf_validity(leaf_der).map_err(|_| CertificateError {
        path: path.to_path_buf(),
        detail: Detail::MalformedCertificate,
    })?;
    if now.as_millis() < not_before.as_millis() {
        return Err(CertificateError {
            path: path.to_path_buf(),
            detail: Detail::NotYetValid {
                not_before_ms: not_before.as_millis(),
            },
        });
    }
    if now.as_millis() >= not_after.as_millis() {
        return Err(CertificateError {
            path: path.to_path_buf(),
            detail: Detail::Expired {
                not_after_ms: not_after.as_millis(),
            },
        });
    }
    Ok((not_before, not_after))
}

/// The reason that a certificate file or a key file was refused.
///
/// # Security invariant
///
/// The rendering names the file and the reason and carries no byte of the
/// document, so an operator can correct the file and a log line cannot disclose
/// key material. The thumbprint that a fixture refusal names is the digest of
/// the public key, which is public material.
#[derive(Debug)]
pub struct CertificateError {
    /// The path of the refused file.
    path: PathBuf,
    /// What is wrong with the file at that path.
    detail: Detail,
}

impl CertificateError {
    /// Returns the path of the refused file.
    ///
    /// # Security invariant
    ///
    /// The path is the value that the adapter opened, so a caller that reports
    /// the failure reports the file that the operator must correct.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Display for CertificateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.path.display(), self.detail)
    }
}

impl Error for CertificateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.detail {
            Detail::Unreadable { source } => Some(source),
            _ => None,
        }
    }
}

/// What is wrong with one certificate file or one key file.
#[derive(Debug)]
enum Detail {
    /// The file does not exist.
    Missing,
    /// The file could not be read.
    Unreadable {
        /// The cause that the file system reported.
        source: io::Error,
    },
    /// The certificate file holds no certificate.
    NoCertificate,
    /// A certificate block is malformed or carries an invalid validity window.
    MalformedCertificate,
    /// The leaf certificate is not valid yet at the current instant.
    NotYetValid {
        /// The `notBefore` instant, in Unix milliseconds.
        not_before_ms: i64,
    },
    /// The leaf certificate has expired at the current instant.
    Expired {
        /// The `notAfter` instant, in Unix milliseconds.
        not_after_ms: i64,
    },
    /// The document is not a PKCS#8 PEM document.
    Malformed,
    /// The document holds a key that is not a supported TLS private key
    /// (`P-256`, `P-384`, or `Ed25519`).
    UnsupportedTlsKey,
    /// The mode grants a group or a world permission.
    Mode {
        /// The mode that the file carries.
        mode: u32,
    },
    /// The platform cannot check the mode.
    ///
    /// The adapter constructs the variant on a platform that cannot check the
    /// mode, so on a platform that can check it the variant is unreachable.
    #[cfg_attr(unix, allow(dead_code))]
    ModeUnchecked,
    /// The key is the committed development fixture.
    Fixture {
        /// The RFC 7638 thumbprint of the fixture key.
        thumbprint: &'static str,
    },
    /// The caller attempted to load PEM files from a non-file `[tls]` mode.
    NotFileBacked,
}

impl From<PrivateKeyError> for Detail {
    /// Maps a shared private-key loader failure to the detail that this loader reports.
    fn from(error: PrivateKeyError) -> Detail {
        match error {
            PrivateKeyError::Read(error) => error.into(),
            PrivateKeyError::Malformed => Detail::Malformed,
            PrivateKeyError::UnsupportedTlsKey | PrivateKeyError::UnsupportedSigningKey => {
                Detail::UnsupportedTlsKey
            }
            PrivateKeyError::Mode(refusal) => refusal.into(),
            PrivateKeyError::Fixture { thumbprint } => Detail::Fixture { thumbprint },
        }
    }
}

impl From<ReadError> for Detail {
    /// Maps a file read failure to the detail that the loader reports.
    fn from(error: ReadError) -> Detail {
        match error {
            ReadError::Missing => Detail::Missing,
            ReadError::Unreadable(source) => Detail::Unreadable { source },
        }
    }
}

impl From<ModeRefusal> for Detail {
    /// Maps a mode refusal to the detail that the loader reports.
    fn from(refusal: ModeRefusal) -> Detail {
        match refusal {
            ModeRefusal::Shared { mode } => Detail::Mode { mode },
            ModeRefusal::Unchecked => Detail::ModeUnchecked,
        }
    }
}

impl fmt::Display for Detail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Detail::Missing => formatter.write_str("the file does not exist"),
            Detail::Unreadable { source } => {
                write!(formatter, "the file cannot be read: {source}")
            }
            Detail::NoCertificate => formatter.write_str("the file holds no certificate"),
            Detail::MalformedCertificate => {
                formatter.write_str("the file holds a certificate that cannot be decoded")
            }
            Detail::NotYetValid { not_before_ms } => write!(
                formatter,
                "the leaf certificate is not valid yet (not_before_ms={not_before_ms})"
            ),
            Detail::Expired { not_after_ms } => write!(
                formatter,
                "the leaf certificate has expired (not_after_ms={not_after_ms})"
            ),
            Detail::Malformed => {
                formatter.write_str("the key file is not a valid PKCS#8 PEM document")
            }
            Detail::UnsupportedTlsKey => formatter.write_str(
                "the key file holds a key that is not a PKCS#8 P-256, P-384, or Ed25519 private key",
            ),
            Detail::Mode { mode } => write!(
                formatter,
                "the key file mode {mode:04o} grants a group or a world permission; restrict it to 0600 with chmod 600"
            ),
            Detail::ModeUnchecked => formatter.write_str(
                "the key file mode cannot be checked on this platform, so the process accepts only the committed development fixture key here, and only when tls.accept_fixture_key is true",
            ),
            Detail::Fixture { thumbprint } => write!(
                formatter,
                "the key file holds the committed development fixture key, whose RFC 7638 thumbprint is {thumbprint}; set tls.accept_fixture_key to true to accept a development key, and never on a deployment reachable from a network"
            ),
            Detail::NotFileBacked => formatter.write_str(
                "file-based TLS certificate loading requires tls.mode = \"files\"",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Encodes one canonical DER TLV for tests.
    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(u8::try_from(len).expect("len < 128"));
        } else if len <= 0xff {
            out.push(0x81);
            out.push(u8::try_from(len).expect("len <= 255"));
        } else {
            out.push(0x82);
            out.push(u8::try_from(len >> 8).expect("high byte"));
            out.push(u8::try_from(len & 0xff).expect("low byte"));
        }
        out.extend_from_slice(body);
        out
    }

    fn minimal_cert_der(not_before: (u8, &[u8]), not_after: (u8, &[u8])) -> Vec<u8> {
        let validity_body = [
            der_tlv(not_before.0, not_before.1),
            der_tlv(not_after.0, not_after.1),
        ]
        .concat();
        let tbs_body = [
            der_tlv(0xA0, &der_tlv(0x02, &[0x02])), // v3
            der_tlv(0x02, &[0x01]),                 // serial
            der_tlv(0x30, &[]),                     // signature alg
            der_tlv(0x30, &[]),                     // issuer
            der_tlv(0x30, &validity_body),          // validity
        ]
        .concat();
        der_tlv(0x30, &der_tlv(0x30, &tbs_body))
    }

    #[test]
    fn parses_committed_dev_certificate_validity_window() {
        let pem = include_bytes!("../../../fixtures/tls/dev-certificate.pem");
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .expect("fixture cert PEM parses");
        let (not_before, not_after) =
            parse_leaf_validity(chain[0].as_ref()).expect("validity parses");
        // 2026-11-01T00:00:00Z -> 1793491200s, 2036-11-01T00:00:00Z -> 2109110400s
        assert_eq!(not_before.as_millis(), 1_793_491_200_000);
        assert_eq!(not_after.as_millis(), 2_109_110_400_000);
    }

    #[test]
    fn rejects_inverted_validity_and_non_canonical_der_lengths() {
        let inverted = minimal_cert_der((0x17, b"361101000000Z"), (0x17, b"261101000000Z"));
        assert_eq!(parse_leaf_validity(&inverted), Err(ValidityError::Inverted));

        let gen_time = minimal_cert_der((0x18, b"20500101000000Z"), (0x18, b"20600101000000Z"));
        let (nb, na) = parse_leaf_validity(&gen_time).expect("GeneralizedTime parses");
        assert!(nb.as_millis() < na.as_millis());

        // Indefinite length (0x80) is rejected.
        assert_eq!(
            parse_leaf_validity(&[0x30, 0x80, 0x00, 0x00]),
            Err(ValidityError::Malformed)
        );
        // Non-canonical long-form length for 2 bytes (0x81 0x02) is rejected.
        assert_eq!(
            parse_leaf_validity(&[0x30, 0x81, 0x02, 0x30, 0x00]),
            Err(ValidityError::Malformed)
        );
    }

    proptest! {
        #[test]
        fn parse_leaf_validity_never_panics_on_arbitrary_bytes(input in proptest::collection::vec(any::<u8>(), 0..512)) {
            if let Ok((nb, na)) = parse_leaf_validity(&input) {
                prop_assert!(nb.as_millis() <= na.as_millis());
            }
        }

        #[test]
        fn parse_leaf_validity_accepts_all_valid_utc_and_generalized_windows(
            y1 in 1970_i64..=2090,
            m1 in 1_i64..=12,
            d1 in 1_i64..=28,
            delta_years in 0_i64..=30,
        ) {
            let y2 = y1 + delta_years;
            let encode = |y: i64, m: i64, d: i64| -> (u8, Vec<u8>) {
                if (1950..=2049).contains(&y) {
                    (0x17, format!("{:02}{:02}{:02}000000Z", y % 100, m, d).into_bytes())
                } else {
                    (0x18, format!("{:04}{:02}{:02}000000Z", y, m, d).into_bytes())
                }
            };
            let (t1, b1) = encode(y1, m1, d1);
            let (t2, b2) = encode(y2, m1, d1);
            let der = minimal_cert_der((t1, &b1), (t2, &b2));
            let (nb, na) = parse_leaf_validity(&der).expect("valid synthetic cert parses");
            prop_assert!(nb.as_millis() <= na.as_millis());
        }
    }

    /// Every refusal names the file and the reason, and none carries a key
    /// byte. The fixture refusal names the thumbprint, which is public
    /// material, and the mode refusal names the mode and the correction.
    #[test]
    fn every_refusal_names_the_file_and_the_reason() {
        let render = |detail: Detail| {
            CertificateError {
                path: PathBuf::from("tls/example.pem"),
                detail,
            }
            .to_string()
        };

        let missing = render(Detail::Missing);
        assert!(missing.starts_with("tls/example.pem: "), "{missing}");
        assert!(missing.contains("does not exist"), "{missing}");

        let unreadable = render(Detail::Unreadable {
            source: io::Error::from(io::ErrorKind::PermissionDenied),
        });
        assert!(unreadable.contains("cannot be read"), "{unreadable}");

        let no_certificate = render(Detail::NoCertificate);
        assert!(
            no_certificate.contains("holds no certificate"),
            "{no_certificate}"
        );

        let not_yet = render(Detail::NotYetValid {
            not_before_ms: 1_800_000_000_000,
        });
        assert!(not_yet.contains("not valid yet"), "{not_yet}");

        let expired = render(Detail::Expired {
            not_after_ms: 1_700_000_000_000,
        });
        assert!(expired.contains("expired"), "{expired}");

        let malformed = render(Detail::Malformed);
        assert!(malformed.contains("PKCS#8 PEM"), "{malformed}");

        let unsupported = render(Detail::UnsupportedTlsKey);
        assert!(unsupported.contains("P-384"), "{unsupported}");

        let mode = render(Detail::Mode { mode: 0o644 });
        assert!(mode.contains("0644"), "{mode}");
        assert!(mode.contains("group or a world permission"), "{mode}");
        assert!(mode.contains("chmod 600"), "{mode}");

        let unchecked = render(Detail::ModeUnchecked);
        assert!(unchecked.contains("cannot be checked"), "{unchecked}");
        assert!(unchecked.contains("tls.accept_fixture_key"), "{unchecked}");

        let fixture = render(Detail::Fixture {
            thumbprint: FIXTURE_THUMBPRINT,
        });
        assert!(fixture.contains(FIXTURE_THUMBPRINT), "{fixture}");
        assert!(fixture.contains("tls.accept_fixture_key"), "{fixture}");
    }
}
