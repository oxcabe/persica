//! Pure mutual TLS (RFC 8705) certificate identity types, SPIFFE workload
//! identifiers, and mutually exclusive token confirmation claims.
//!
//! This module contains zero TLS, X.509 ASN.1, or socket dependencies. The
//! transport adapter extracts [`PresentedClientCert`] once per verified mutual
//! TLS connection and supplies it as an immutable value inside core capability
//! contexts.
//!
//! # Security invariant
//!
//! Every identifier and thumbprint parses through a bounded linear byte
//! scanner. Certificate thumbprints compare in constant time through
//! [`subtle::ConstantTimeEq`], and [`ConfirmationClaim`] models DPoP (`jkt`)
//! and mutual TLS (`x5t#S256`) bindings as mutually exclusive enum variants so
//! ambiguous dual-bound tokens are unrepresentable.

use core::fmt;
use core::hash::{Hash, Hasher};
use core::net::IpAddr;
use core::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use subtle::ConstantTimeEq as _;
use thiserror::Error;

use crate::digest::decode_canonical_base64url;
use crate::key::JwkThumbprint;
use crate::time::Timestamp;

/// Exact byte length of one SHA-256 certificate thumbprint.
pub const CERT_THUMBPRINT_BYTES: usize = 32;

/// Exact character length of one canonical unpadded base64url `x5t#S256`
/// thumbprint string.
pub const CERT_THUMBPRINT_ENCODED_LEN: usize = 43;

/// Maximum number of pinned certificate thumbprints registered for one
/// `self_signed_tls_client_auth` client.
pub const MAX_CLIENT_CERT_THUMBPRINTS: usize = 8;

/// Maximum accepted byte length of one SPIFFE identifier URI.
pub const MAX_SPIFFE_ID_BYTES: usize = 2_048;

/// Maximum accepted byte length of one SPIFFE trust domain component.
pub const MAX_SPIFFE_TRUST_DOMAIN_BYTES: usize = 255;

/// Maximum accepted byte length of one `tls_client_auth` subject string.
pub const MAX_MTLS_SUBJECT_BYTES: usize = 512;

/// SHA-256 thumbprint of one DER-encoded X.509 client certificate (RFC 8705
/// section 3.1 `x5t#S256`).
///
/// # Security invariant
///
/// Always holds exactly 32 digest bytes and compares equal in constant time
/// through [`subtle::ConstantTimeEq`]. Parsing rejects non-canonical, padded,
/// or wrong-length encodings before returning a value.
#[derive(Clone, Copy)]
pub struct CertThumbprint([u8; CERT_THUMBPRINT_BYTES]);

impl CertThumbprint {
    /// Wraps a fixed 32-byte SHA-256 certificate digest.
    ///
    /// # Security invariant
    ///
    /// The fixed array width makes truncated or oversized digests
    /// unrepresentable.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; CERT_THUMBPRINT_BYTES]) -> CertThumbprint {
        CertThumbprint(bytes)
    }

    /// Computes the RFC 8705 section 3.1 SHA-256 thumbprint over raw DER
    /// certificate bytes.
    ///
    /// # Security invariant
    ///
    /// Hashes the exact DER octets through [`carozo_crypto::sha256`] without
    /// modifying or normalizing the certificate encoding.
    #[must_use]
    pub fn from_der(der: &[u8]) -> CertThumbprint {
        CertThumbprint(carozo_crypto::sha256(der))
    }

    /// Parses a canonical 43-character unpadded base64url `x5t#S256` string.
    ///
    /// # Security invariant
    ///
    /// Enforces exact 43-character length and canonical re-encoding so one
    /// certificate thumbprint admits exactly one wire spelling.
    ///
    /// # Error Conditions
    ///
    /// Returns [`CertThumbprintError::Malformed`] when the string is not a
    /// canonical 43-character unpadded base64url encoding of 32 bytes.
    pub fn parse(value: &str) -> Result<CertThumbprint, CertThumbprintError> {
        let bytes =
            decode_canonical_base64url::<CERT_THUMBPRINT_BYTES, CERT_THUMBPRINT_ENCODED_LEN>(value)
                .ok_or(CertThumbprintError::Malformed)?;
        Ok(CertThumbprint(bytes))
    }

    /// Returns the raw 32-byte SHA-256 digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CERT_THUMBPRINT_BYTES] {
        &self.0
    }

    /// Encodes this thumbprint as a canonical 43-character unpadded base64url
    /// `x5t#S256` string.
    #[must_use]
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

impl PartialEq for CertThumbprint {
    /// Compares two certificate thumbprints in constant time.
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for CertThumbprint {}

impl Hash for CertThumbprint {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl fmt::Display for CertThumbprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.encode())
    }
}

impl fmt::Debug for CertThumbprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "CertThumbprint({})", self.encode())
    }
}

impl FromStr for CertThumbprint {
    type Err = CertThumbprintError;

    fn from_str(value: &str) -> Result<CertThumbprint, CertThumbprintError> {
        CertThumbprint::parse(value)
    }
}

/// Reason that an `x5t#S256` certificate thumbprint string was refused.
///
/// # Security invariant
///
/// Carries zero input bytes so diagnostics never echo untrusted strings.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum CertThumbprintError {
    /// The string is not a canonical 43-character unpadded base64url digest.
    #[error("the certificate thumbprint is not a canonical 43-character base64url digest")]
    Malformed,
}

/// Closed, mutually exclusive sender-constraint confirmation claim (`cnf`).
///
/// # Security invariant
///
/// Represents either an RFC 9449 DPoP JWK SHA-256 thumbprint (`cnf.jkt`) or an
/// RFC 8705 X.509 certificate SHA-256 thumbprint (`cnf.x5t#S256`), never both
/// at once. Downstream verifiers, grant stores, and serializers cannot produce
/// or accept conflicting confirmation claims.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub enum ConfirmationClaim {
    /// RFC 9449 section 6.1 DPoP public-key thumbprint (`cnf.jkt`).
    DpopJkt(JwkThumbprint),
    /// RFC 8705 section 3.1 mutual TLS client certificate thumbprint
    /// (`cnf.x5t#S256`).
    CertThumbprint(CertThumbprint),
}

impl ConfirmationClaim {
    /// Returns the DPoP JWK thumbprint when this claim is DPoP-bound.
    #[must_use]
    pub const fn dpop_jkt(&self) -> Option<&JwkThumbprint> {
        match self {
            ConfirmationClaim::DpopJkt(jkt) => Some(jkt),
            ConfirmationClaim::CertThumbprint(_) => None,
        }
    }

    /// Returns the certificate thumbprint when this claim is mutual-TLS-bound.
    #[must_use]
    pub const fn cert_thumbprint(&self) -> Option<&CertThumbprint> {
        match self {
            ConfirmationClaim::CertThumbprint(thumbprint) => Some(thumbprint),
            ConfirmationClaim::DpopJkt(_) => None,
        }
    }
}

/// Validated SPIFFE workload identifier (`spiffe://<trust-domain>/<path>`).
///
/// # Security invariant
///
/// Enforces the exact lowercase `spiffe://` scheme, a bounded lowercase trust
/// domain (`1..=255` bytes from `[a-z0-9._-]`), and a non-empty normalized
/// workload path with zero empty segments, zero dot segments (`.` or `..`),
/// zero query components, and zero fragment components.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct SpiffeId {
    raw: String,
    trust_domain_end: usize,
}

impl SpiffeId {
    /// Parses one SPIFFE workload identifier using a linear byte scanner.
    ///
    /// # Security invariant
    ///
    /// Rejects uppercase schemes or trust domains, missing or trailing slashes,
    /// empty path segments, `.` and `..` traversal segments, percent escapes,
    /// queries, fragments, and inputs exceeding [`MAX_SPIFFE_ID_BYTES`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`SpiffeIdError`] when any structural or character invariant
    /// fails.
    pub fn parse(value: &str) -> Result<SpiffeId, SpiffeIdError> {
        if value.is_empty() {
            return Err(SpiffeIdError::Empty);
        }
        if value.len() > MAX_SPIFFE_ID_BYTES {
            return Err(SpiffeIdError::TooLong);
        }
        let Some(rest) = value.strip_prefix("spiffe://") else {
            return Err(SpiffeIdError::InvalidScheme);
        };
        let Some(slash_offset) = rest.find('/') else {
            return Err(SpiffeIdError::InvalidPath);
        };
        let trust_domain = &rest[..slash_offset];
        if trust_domain.is_empty()
            || trust_domain.len() > MAX_SPIFFE_TRUST_DOMAIN_BYTES
            || !trust_domain
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
        {
            return Err(SpiffeIdError::InvalidTrustDomain);
        }

        let path = &rest[slash_offset..];
        if path.len() <= 1 || path.ends_with('/') {
            return Err(SpiffeIdError::InvalidPath);
        }
        for segment in path[1..].split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(SpiffeIdError::InvalidPath);
            }
            if !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(SpiffeIdError::InvalidPath);
            }
        }

        let trust_domain_end = "spiffe://".len() + slash_offset;
        Ok(SpiffeId {
            raw: value.to_owned(),
            trust_domain_end,
        })
    }

    /// Returns the full canonical SPIFFE identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the lowercase trust domain component without the scheme or path.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.raw["spiffe://".len()..self.trust_domain_end]
    }

    /// Returns the normalized workload path beginning with `/`.
    #[must_use]
    pub fn workload_path(&self) -> &str {
        &self.raw[self.trust_domain_end..]
    }
}

impl fmt::Display for SpiffeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.raw)
    }
}

impl FromStr for SpiffeId {
    type Err = SpiffeIdError;

    fn from_str(value: &str) -> Result<SpiffeId, SpiffeIdError> {
        SpiffeId::parse(value)
    }
}

/// Reason that a SPIFFE workload identifier was refused.
///
/// # Security invariant
///
/// Carries zero input bytes so diagnostics never echo attacker-controlled text.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum SpiffeIdError {
    /// The input is empty.
    #[error("the SPIFFE identifier is empty")]
    Empty,
    /// The input exceeds [`MAX_SPIFFE_ID_BYTES`].
    #[error("the SPIFFE identifier exceeds 2048 bytes")]
    TooLong,
    /// The input does not begin with exact lowercase `spiffe://`.
    #[error("the SPIFFE identifier must begin with lowercase spiffe://")]
    InvalidScheme,
    /// The trust domain is empty, exceeds 255 bytes, or carries invalid bytes.
    #[error("the SPIFFE trust domain is invalid")]
    InvalidTrustDomain,
    /// The workload path is missing, unnormalized, or carries invalid bytes.
    #[error("the SPIFFE workload path is invalid")]
    InvalidPath,
}

/// Internal validated representation sealed inside [`TlsClientAuthSubject`].
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum TlsClientAuthSubjectInner {
    SubjectDn(String),
    SanDns(String),
    SanUri(String),
    Spiffe(SpiffeId),
    SanIp(IpAddr),
    SanEmail(String),
}

/// Borrowed view of a validated [`TlsClientAuthSubject`].
///
/// # Security invariant
///
/// Separates validated [`SpiffeId`] URI SAN constraints from non-SPIFFE URI
/// SAN constraints so matchers and serializers inspect pre-validated values
/// without re-scanning `spiffe://` prefixes or constructing raw strings.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum TlsClientAuthSubjectRef<'a> {
    /// Exact RFC 4514 string representation of the certificate subject DN
    /// (`tls_client_auth_subject_dn`).
    SubjectDn(&'a str),
    /// DNS Subject Alternative Name (`tls_client_auth_san_dns`).
    SanDns(&'a str),
    /// Non-SPIFFE URI Subject Alternative Name (`tls_client_auth_san_uri`).
    SanUri(&'a str),
    /// Canonical SPIFFE workload identifier URI Subject Alternative Name
    /// (`tls_client_auth_san_uri` with the `spiffe://` scheme).
    Spiffe(&'a SpiffeId),
    /// IP address Subject Alternative Name (`tls_client_auth_san_ip`).
    SanIp(IpAddr),
    /// Email (`rfc822Name`) Subject Alternative Name
    /// (`tls_client_auth_san_email`).
    SanEmail(&'a str),
}

/// Registered client certificate subject constraint for RFC 8705 section 2.1
/// PKI mutual TLS authentication (`tls_client_auth`).
///
/// # Security invariant
///
/// The internal representation is sealed so every string variant passes
/// bounded printable-ASCII validation at construction, and any URI beginning
/// with `spiffe://` parses once into a canonical [`SpiffeId`]. Exactly one
/// subject attribute is configured per client, preventing ambiguous
/// multi-attribute fallback.
///
/// ```compile_fail,E0423
/// # use carozo::TlsClientAuthSubject;
/// let _forged = TlsClientAuthSubject::SanUri(String::from("spiffe://INVALID"));
/// ```
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct TlsClientAuthSubject(TlsClientAuthSubjectInner);

impl TlsClientAuthSubject {
    /// Constructs a validated `tls_client_auth_subject_dn` constraint.
    ///
    /// # Error Conditions
    ///
    /// Returns [`MtlsSubjectError`] when the value is empty, exceeds
    /// [`MAX_MTLS_SUBJECT_BYTES`], or carries control bytes.
    pub fn subject_dn(value: &str) -> Result<TlsClientAuthSubject, MtlsSubjectError> {
        validate_printable_subject(value)?;
        Ok(TlsClientAuthSubject(TlsClientAuthSubjectInner::SubjectDn(
            value.to_owned(),
        )))
    }

    /// Constructs a validated `tls_client_auth_san_dns` constraint.
    ///
    /// # Error Conditions
    ///
    /// Returns [`MtlsSubjectError`] when the value is empty, exceeds
    /// [`MAX_MTLS_SUBJECT_BYTES`], or carries whitespace or control bytes.
    pub fn san_dns(value: &str) -> Result<TlsClientAuthSubject, MtlsSubjectError> {
        validate_visible_subject(value)?;
        Ok(TlsClientAuthSubject(TlsClientAuthSubjectInner::SanDns(
            value.to_owned(),
        )))
    }

    /// Constructs a validated `tls_client_auth_san_uri` constraint.
    ///
    /// When `value` starts with `spiffe://` (case-insensitively), this
    /// constructor validates and stores a canonical [`SpiffeId`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`MtlsSubjectError`] when the value is empty, exceeds
    /// [`MAX_MTLS_SUBJECT_BYTES`], carries whitespace or control bytes, or
    /// holds a malformed SPIFFE URI.
    pub fn san_uri(value: &str) -> Result<TlsClientAuthSubject, MtlsSubjectError> {
        validate_visible_subject(value)?;
        let bytes = value.as_bytes();
        if bytes.len() >= 9 && bytes[..9].eq_ignore_ascii_case(b"spiffe://") {
            let spiffe = SpiffeId::parse(value).map_err(|_| MtlsSubjectError::InvalidSpiffeId)?;
            return Ok(TlsClientAuthSubject(TlsClientAuthSubjectInner::Spiffe(
                spiffe,
            )));
        }
        Ok(TlsClientAuthSubject(TlsClientAuthSubjectInner::SanUri(
            value.to_owned(),
        )))
    }

    /// Constructs a validated SPIFFE workload URI SAN constraint directly from
    /// a [`SpiffeId`].
    #[must_use]
    pub const fn spiffe(id: SpiffeId) -> TlsClientAuthSubject {
        TlsClientAuthSubject(TlsClientAuthSubjectInner::Spiffe(id))
    }

    /// Constructs a `tls_client_auth_san_ip` constraint from a validated
    /// [`IpAddr`].
    #[must_use]
    pub const fn san_ip(addr: IpAddr) -> TlsClientAuthSubject {
        TlsClientAuthSubject(TlsClientAuthSubjectInner::SanIp(addr))
    }

    /// Constructs a validated `tls_client_auth_san_email` constraint.
    ///
    /// # Error Conditions
    ///
    /// Returns [`MtlsSubjectError`] when the value is empty, exceeds
    /// [`MAX_MTLS_SUBJECT_BYTES`], carries whitespace or control bytes, or
    /// lacks an `@` separator.
    pub fn san_email(value: &str) -> Result<TlsClientAuthSubject, MtlsSubjectError> {
        validate_visible_subject(value)?;
        let Some((local, domain)) = value.split_once('@') else {
            return Err(MtlsSubjectError::Malformed);
        };
        if local.is_empty() || domain.is_empty() || domain.contains('@') {
            return Err(MtlsSubjectError::Malformed);
        }
        Ok(TlsClientAuthSubject(TlsClientAuthSubjectInner::SanEmail(
            value.to_owned(),
        )))
    }

    /// Returns a borrowed view of this validated subject constraint.
    #[must_use]
    pub fn as_ref(&self) -> TlsClientAuthSubjectRef<'_> {
        match &self.0 {
            TlsClientAuthSubjectInner::SubjectDn(dn) => {
                TlsClientAuthSubjectRef::SubjectDn(dn.as_str())
            }
            TlsClientAuthSubjectInner::SanDns(dns) => TlsClientAuthSubjectRef::SanDns(dns.as_str()),
            TlsClientAuthSubjectInner::SanUri(uri) => TlsClientAuthSubjectRef::SanUri(uri.as_str()),
            TlsClientAuthSubjectInner::Spiffe(spiffe) => TlsClientAuthSubjectRef::Spiffe(spiffe),
            TlsClientAuthSubjectInner::SanIp(ip) => TlsClientAuthSubjectRef::SanIp(*ip),
            TlsClientAuthSubjectInner::SanEmail(email) => {
                TlsClientAuthSubjectRef::SanEmail(email.as_str())
            }
        }
    }
}

/// Validates printable ASCII text (`0x20..=0x7E`) for a subject DN.
fn validate_printable_subject(value: &str) -> Result<(), MtlsSubjectError> {
    if value.is_empty() {
        return Err(MtlsSubjectError::Empty);
    }
    if value.len() > MAX_MTLS_SUBJECT_BYTES {
        return Err(MtlsSubjectError::TooLong);
    }
    if value.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
        return Err(MtlsSubjectError::ForbiddenCharacter);
    }
    Ok(())
}

/// Validates visible ASCII text (`0x21..=0x7E`) without whitespace for SANs.
fn validate_visible_subject(value: &str) -> Result<(), MtlsSubjectError> {
    if value.is_empty() {
        return Err(MtlsSubjectError::Empty);
    }
    if value.len() > MAX_MTLS_SUBJECT_BYTES {
        return Err(MtlsSubjectError::TooLong);
    }
    if value.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(MtlsSubjectError::ForbiddenCharacter);
    }
    Ok(())
}

/// Reason that a [`TlsClientAuthSubject`] value was refused.
///
/// # Security invariant
///
/// Carries zero input bytes so configuration errors cannot echo raw input.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum MtlsSubjectError {
    /// The subject value is empty.
    #[error("the mutual TLS client subject value is empty")]
    Empty,
    /// The subject value exceeds [`MAX_MTLS_SUBJECT_BYTES`].
    #[error("the mutual TLS client subject value exceeds 512 bytes")]
    TooLong,
    /// The subject value contains control or disallowed whitespace bytes.
    #[error("the mutual TLS client subject value carries a forbidden character")]
    ForbiddenCharacter,
    /// A `spiffe://` SAN URI failed canonical SPIFFE validation.
    #[error("the SPIFFE SAN URI is malformed")]
    InvalidSpiffeId,
    /// The subject value failed structural validation.
    #[error("the mutual TLS client subject value is malformed")]
    Malformed,
}

/// Bounded set of `1..=8` unique pinned certificate SHA-256 thumbprints for
/// RFC 8705 section 2.2 `self_signed_tls_client_auth`.
///
/// # Security invariant
///
/// Holds between 1 and [`MAX_CLIENT_CERT_THUMBPRINTS`] unique
/// [`CertThumbprint`] values. Membership checks scan every entry using
/// constant-time digest equality without early exit so certificate rotation
/// sets do not leak matching positions through timing.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct ClientCertThumbprintSet(Vec<CertThumbprint>);

impl ClientCertThumbprintSet {
    /// Builds a validated set of `1..=8` unique certificate thumbprints.
    ///
    /// # Error Conditions
    ///
    /// Returns [`CertThumbprintSetError`] when the set is empty, exceeds
    /// [`MAX_CLIENT_CERT_THUMBPRINTS`], or contains duplicate thumbprints.
    pub fn new(
        thumbprints: Vec<CertThumbprint>,
    ) -> Result<ClientCertThumbprintSet, CertThumbprintSetError> {
        if thumbprints.is_empty() {
            return Err(CertThumbprintSetError::Empty);
        }
        if thumbprints.len() > MAX_CLIENT_CERT_THUMBPRINTS {
            return Err(CertThumbprintSetError::TooMany);
        }
        for (index, candidate) in thumbprints.iter().enumerate() {
            if thumbprints[..index].iter().any(|prior| prior == candidate) {
                return Err(CertThumbprintSetError::Duplicate);
            }
        }
        Ok(ClientCertThumbprintSet(thumbprints))
    }

    /// Creates a single-entry certificate thumbprint set.
    #[must_use]
    pub fn single(thumbprint: CertThumbprint) -> ClientCertThumbprintSet {
        ClientCertThumbprintSet(vec![thumbprint])
    }

    /// Returns the registered certificate thumbprints in registration order.
    #[must_use]
    pub fn thumbprints(&self) -> &[CertThumbprint] {
        &self.0
    }

    /// Reports whether `candidate` matches any thumbprint in this set using a
    /// full constant-time scan over every entry.
    #[must_use]
    pub fn contains(&self, candidate: &CertThumbprint) -> bool {
        let mut matched = subtle::Choice::from(0u8);
        for expected in &self.0 {
            matched |= expected.as_bytes().ct_eq(candidate.as_bytes());
        }
        bool::from(matched)
    }
}

/// Reason that a [`ClientCertThumbprintSet`] construction was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum CertThumbprintSetError {
    /// Zero thumbprints were provided.
    #[error("the client certificate thumbprint set must contain at least one thumbprint")]
    Empty,
    /// More than [`MAX_CLIENT_CERT_THUMBPRINTS`] thumbprints were provided.
    #[error("the client certificate thumbprint set exceeds the maximum of eight entries")]
    TooMany,
    /// Two entries carried identical thumbprints.
    #[error("the client certificate thumbprint set contains a duplicate thumbprint")]
    Duplicate,
}

/// Subject and Subject Alternative Name attributes extracted from a client
/// leaf certificate verified against a general PKI CA bundle.
///
/// # Security invariant
///
/// Nested exclusively inside [`CertTrust::GeneralCa`] and
/// [`CertTrust::GeneralAndSpiffe`] so self-signed certificates and
/// SPIFFE-only certificates cannot carry general PKI subject attributes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GeneralPkiAttrs {
    subject_dn: Option<String>,
    san_dns: Vec<String>,
    san_uri: Vec<String>,
    san_ip: Vec<IpAddr>,
    san_email: Vec<String>,
}

impl GeneralPkiAttrs {
    /// Constructs an empty set of general PKI subject and SAN attributes.
    #[must_use]
    pub const fn new() -> GeneralPkiAttrs {
        GeneralPkiAttrs {
            subject_dn: None,
            san_dns: Vec::new(),
            san_uri: Vec::new(),
            san_ip: Vec::new(),
            san_email: Vec::new(),
        }
    }

    /// Attaches the extracted RFC 4514 subject distinguished name.
    #[must_use]
    pub fn with_subject_dn(mut self, subject_dn: Option<String>) -> GeneralPkiAttrs {
        self.subject_dn = subject_dn;
        self
    }

    /// Attaches extracted DNS Subject Alternative Names.
    #[must_use]
    pub fn with_san_dns(mut self, san_dns: Vec<String>) -> GeneralPkiAttrs {
        self.san_dns = san_dns;
        self
    }

    /// Attaches extracted URI Subject Alternative Names.
    #[must_use]
    pub fn with_san_uri(mut self, san_uri: Vec<String>) -> GeneralPkiAttrs {
        self.san_uri = san_uri;
        self
    }

    /// Attaches extracted IP address Subject Alternative Names.
    #[must_use]
    pub fn with_san_ip(mut self, san_ip: Vec<IpAddr>) -> GeneralPkiAttrs {
        self.san_ip = san_ip;
        self
    }

    /// Attaches extracted email Subject Alternative Names.
    #[must_use]
    pub fn with_san_email(mut self, san_email: Vec<String>) -> GeneralPkiAttrs {
        self.san_email = san_email;
        self
    }

    /// Returns the extracted RFC 4514 subject DN, when present.
    #[must_use]
    pub fn subject_dn(&self) -> Option<&str> {
        self.subject_dn.as_deref()
    }

    /// Returns the extracted DNS SAN values.
    #[must_use]
    pub fn san_dns(&self) -> &[String] {
        &self.san_dns
    }

    /// Returns the extracted URI SAN values.
    #[must_use]
    pub fn san_uri(&self) -> &[String] {
        &self.san_uri
    }

    /// Returns the extracted IP address SAN values.
    #[must_use]
    pub fn san_ip(&self) -> &[IpAddr] {
        &self.san_ip
    }

    /// Returns the extracted email SAN values.
    #[must_use]
    pub fn san_email(&self) -> &[String] {
        &self.san_email
    }
}

/// Cryptographic trust provenance established for a presented mutual TLS
/// client certificate during handshake verification.
///
/// # Security invariant
///
/// Separates self-signed proof-of-possession, trust-domain-isolated SPIFFE
/// bundle verification, and general PKI CA verification into distinct variants
/// carrying only the attributes valid for that trust level. Because
/// [`GeneralPkiAttrs`] exists only inside [`CertTrust::GeneralCa`] and
/// [`CertTrust::GeneralAndSpiffe`], self-signed and SPIFFE-only certificates
/// cannot carry or match general PKI `tls_client_auth` attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertTrust {
    /// The client proved possession of the leaf certificate key during the TLS
    /// handshake without chaining to any configured CA bundle.
    SelfSigned,
    /// The leaf certificate chain verified exclusively against the isolated CA
    /// bundle registered for the exact trust domain of this [`SpiffeId`].
    SpiffeOnly(SpiffeId),
    /// The leaf certificate chain verified against the general client PKI CA
    /// bundle without matching an isolated SPIFFE trust-domain bundle.
    GeneralCa(GeneralPkiAttrs),
    /// The leaf certificate chain verified against both the general client PKI
    /// CA bundle and the isolated CA bundle registered for this [`SpiffeId`].
    GeneralAndSpiffe {
        /// Trust-domain-verified SPIFFE workload identifier.
        spiffe: SpiffeId,
        /// Subject and SAN attributes verified under the general PKI CA bundle.
        pki: GeneralPkiAttrs,
    },
}

/// Pure representation of one client X.509 certificate authenticated during a
/// mutual TLS 1.3 handshake.
///
/// # Security invariant
///
/// The transport adapter constructs this value only after TLS 1.3
/// `CertificateVerify` proof-of-possession succeeds. Trust provenance and
/// trust-scoped subject attributes travel together inside [`CertTrust`] so
/// general PKI CA trust and isolated SPIFFE trust-domain bundles cannot be
/// conflated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresentedClientCert {
    thumbprint: CertThumbprint,
    trust: CertTrust,
    not_after: Option<Timestamp>,
}

impl PresentedClientCert {
    /// Constructs a presented client certificate record from its leaf
    /// thumbprint and verified [`CertTrust`] provenance.
    #[must_use]
    pub const fn new(thumbprint: CertThumbprint, trust: CertTrust) -> PresentedClientCert {
        PresentedClientCert {
            thumbprint,
            trust,
            not_after: None,
        }
    }

    /// Attaches the leaf certificate `notAfter` expiration instant extracted
    /// during handshake verification.
    ///
    /// # Security invariant
    ///
    /// Enables per-request expiry enforcement on persistent connections so a
    /// certificate that expires after handshake completion fails closed.
    #[must_use]
    pub const fn with_not_after(mut self, not_after: Option<Timestamp>) -> PresentedClientCert {
        self.not_after = not_after;
        self
    }

    /// Returns the SHA-256 thumbprint (`x5t#S256`) of the leaf certificate.
    #[must_use]
    pub const fn thumbprint(&self) -> CertThumbprint {
        self.thumbprint
    }

    /// Returns the cryptographic trust provenance established for this
    /// certificate.
    #[must_use]
    pub const fn trust(&self) -> &CertTrust {
        &self.trust
    }

    /// Returns the general PKI subject and SAN attributes when this
    /// certificate verified against the general client PKI CA bundle.
    #[must_use]
    pub const fn general_pki(&self) -> Option<&GeneralPkiAttrs> {
        match &self.trust {
            CertTrust::GeneralCa(pki) | CertTrust::GeneralAndSpiffe { pki, .. } => Some(pki),
            CertTrust::SelfSigned | CertTrust::SpiffeOnly(_) => None,
        }
    }

    /// Returns the extracted RFC 4514 subject DN when general PKI trust was
    /// established.
    #[must_use]
    pub fn subject_dn(&self) -> Option<&str> {
        self.general_pki().and_then(GeneralPkiAttrs::subject_dn)
    }

    /// Returns the extracted DNS SAN values when general PKI trust was
    /// established, or an empty slice otherwise.
    #[must_use]
    pub fn san_dns(&self) -> &[String] {
        self.general_pki().map_or(&[], GeneralPkiAttrs::san_dns)
    }

    /// Returns the extracted URI SAN values when general PKI trust was
    /// established, or an empty slice otherwise.
    #[must_use]
    pub fn san_uri(&self) -> &[String] {
        self.general_pki().map_or(&[], GeneralPkiAttrs::san_uri)
    }

    /// Returns the extracted IP address SAN values when general PKI trust was
    /// established, or an empty slice otherwise.
    #[must_use]
    pub fn san_ip(&self) -> &[IpAddr] {
        self.general_pki().map_or(&[], GeneralPkiAttrs::san_ip)
    }

    /// Returns the extracted email SAN values when general PKI trust was
    /// established, or an empty slice otherwise.
    #[must_use]
    pub fn san_email(&self) -> &[String] {
        self.general_pki().map_or(&[], GeneralPkiAttrs::san_email)
    }

    /// Returns the leaf certificate `notAfter` expiration instant, when
    /// recorded by the transport adapter.
    #[must_use]
    pub const fn not_after(&self) -> Option<Timestamp> {
        self.not_after
    }

    /// Reports whether the leaf certificate reached or passed its recorded
    /// `notAfter` expiration instant at `now`.
    ///
    /// # Security invariant
    ///
    /// Evaluates expiration strictly against caller-supplied `now` with zero
    /// ambient clock access. Treats `now >= not_after` as expired so
    /// long-lived connections cannot authenticate or prove possession with an
    /// expired leaf certificate.
    #[must_use]
    pub const fn is_expired_at(&self, now: Timestamp) -> bool {
        match self.not_after {
            Some(exp) => now.as_millis() >= exp.as_millis(),
            None => false,
        }
    }

    /// Reports whether the certificate chain verified against any configured
    /// CA trust anchor (general PKI or SPIFFE trust domain).
    #[must_use]
    pub const fn is_ca_verified(&self) -> bool {
        !matches!(self.trust, CertTrust::SelfSigned)
    }

    /// Reports whether the certificate chain verified against the general
    /// client PKI CA bundle.
    #[must_use]
    pub const fn is_general_ca_verified(&self) -> bool {
        self.general_pki().is_some()
    }

    /// Returns the trust-domain-verified SPIFFE identifier, when present.
    #[must_use]
    pub const fn verified_spiffe_id(&self) -> Option<&SpiffeId> {
        match &self.trust {
            CertTrust::SpiffeOnly(id) | CertTrust::GeneralAndSpiffe { spiffe: id, .. } => Some(id),
            CertTrust::SelfSigned | CertTrust::GeneralCa(_) => None,
        }
    }

    /// Reports whether this certificate satisfies one RFC 8705 section 2.1
    /// `tls_client_auth` subject constraint.
    ///
    /// # Security invariant
    ///
    /// Returns `false` for `SubjectDn`, `SanDns`, `SanIp`, `SanEmail`, and
    /// non-SPIFFE `SanUri` constraints unless [`Self::general_pki`] is `Some`,
    /// isolating SPIFFE trust-domain CAs from general PKI clients. For
    /// `Spiffe` constraints, matches strictly against the verified
    /// [`SpiffeId`] on [`CertTrust::SpiffeOnly`] and
    /// [`CertTrust::GeneralAndSpiffe`], and falls back to exact URI SAN
    /// matching only under [`CertTrust::GeneralCa`].
    #[must_use]
    pub fn matches_tls_client_auth(&self, expected: &TlsClientAuthSubject) -> bool {
        match expected.as_ref() {
            TlsClientAuthSubjectRef::Spiffe(expected_spiffe) => match &self.trust {
                CertTrust::SpiffeOnly(verified)
                | CertTrust::GeneralAndSpiffe {
                    spiffe: verified, ..
                } => verified == expected_spiffe,
                CertTrust::GeneralCa(pki) => pki
                    .san_uri()
                    .iter()
                    .any(|candidate| candidate == expected_spiffe.as_str()),
                CertTrust::SelfSigned => false,
            },
            other => {
                let Some(pki) = self.general_pki() else {
                    return false;
                };
                match other {
                    TlsClientAuthSubjectRef::SubjectDn(dn) => pki.subject_dn() == Some(dn),
                    TlsClientAuthSubjectRef::SanDns(dns) => pki
                        .san_dns()
                        .iter()
                        .any(|candidate| candidate.eq_ignore_ascii_case(dns)),
                    TlsClientAuthSubjectRef::SanUri(uri) => {
                        pki.san_uri().iter().any(|candidate| candidate == uri)
                    }
                    TlsClientAuthSubjectRef::SanIp(ip) => pki.san_ip().contains(&ip),
                    TlsClientAuthSubjectRef::SanEmail(email) => {
                        pki.san_email().iter().any(|candidate| candidate == email)
                    }
                    TlsClientAuthSubjectRef::Spiffe(_) => unreachable!(),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::{Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn cert_thumbprint_round_trips_and_rejects_non_canonical_inputs() {
        let thumbprint = CertThumbprint::from_der(b"synthetic-der-certificate-bytes");
        let encoded = thumbprint.encode();
        assert_eq!(encoded.len(), CERT_THUMBPRINT_ENCODED_LEN);
        assert_eq!(CertThumbprint::parse(&encoded), Ok(thumbprint));
        assert_eq!(thumbprint.to_string(), encoded);
        assert_eq!(encoded.parse::<CertThumbprint>(), Ok(thumbprint));

        // Wrong length, padding, and non-canonical trailing bits fail closed.
        assert_eq!(
            CertThumbprint::parse(""),
            Err(CertThumbprintError::Malformed)
        );
        assert_eq!(
            CertThumbprint::parse(&format!("{encoded}=")),
            Err(CertThumbprintError::Malformed)
        );
        let mut non_canonical = encoded.into_bytes();
        // Flip the lowest 2 unused bits in the final base64url character.
        non_canonical[42] = if non_canonical[42] == b'B' {
            b'C'
        } else {
            b'B'
        };
        let non_canonical_str = String::from_utf8(non_canonical).expect("ASCII");
        assert_eq!(
            CertThumbprint::parse(&non_canonical_str),
            Err(CertThumbprintError::Malformed)
        );
    }

    #[test]
    fn spiffe_id_validates_strict_canonical_syntax() {
        let valid = SpiffeId::parse("spiffe://prod.example.org/ns/payments/sa/checkout")
            .expect("valid SPIFFE ID");
        assert_eq!(valid.trust_domain(), "prod.example.org");
        assert_eq!(valid.workload_path(), "/ns/payments/sa/checkout");
        assert_eq!(
            valid.as_str(),
            "spiffe://prod.example.org/ns/payments/sa/checkout"
        );

        for invalid in [
            "",
            "SPIFFE://prod.example.org/workload",
            "https://prod.example.org/workload",
            "spiffe://Prod.Example.Org/workload",
            "spiffe://prod.example.org",
            "spiffe://prod.example.org/",
            "spiffe://prod.example.org/workload/",
            "spiffe://prod.example.org//workload",
            "spiffe://prod.example.org/./workload",
            "spiffe://prod.example.org/../workload",
            "spiffe://prod.example.org/workload?a=1",
            "spiffe://prod.example.org/workload#frag",
            "spiffe://prod.example.org/work%20load",
            "spiffe://user@prod.example.org/workload",
            "spiffe://prod.example.org:8443/workload",
        ] {
            assert!(
                SpiffeId::parse(invalid).is_err(),
                "SPIFFE ID must be rejected: {invalid}"
            );
        }

        let too_long_domain = format!("spiffe://{}/workload", "a".repeat(256));
        assert_eq!(
            SpiffeId::parse(&too_long_domain),
            Err(SpiffeIdError::InvalidTrustDomain)
        );
        let too_long_total = format!("spiffe://example.org/{}", "a".repeat(2040));
        assert_eq!(
            SpiffeId::parse(&too_long_total),
            Err(SpiffeIdError::TooLong)
        );
    }

    #[test]
    fn presented_client_cert_enforces_ca_verification_and_spiffe_matching() {
        let thumbprint = CertThumbprint::from_bytes([0x44u8; 32]);
        let spiffe = SpiffeId::parse("spiffe://prod.example/ns/default/sa/api").unwrap();

        // Unverified (self-signed) certificate carries no general PKI attributes
        // and never satisfies tls_client_auth.
        let self_signed = PresentedClientCert::new(thumbprint, CertTrust::SelfSigned);
        assert!(!self_signed.is_ca_verified());
        assert!(!self_signed.is_general_ca_verified());
        assert_eq!(self_signed.verified_spiffe_id(), None);
        assert_eq!(self_signed.subject_dn(), None);
        assert!(self_signed.san_dns().is_empty());
        assert!(self_signed.san_uri().is_empty());
        assert!(self_signed.san_ip().is_empty());
        assert!(self_signed.san_email().is_empty());
        assert!(
            !self_signed.matches_tls_client_auth(
                &TlsClientAuthSubject::subject_dn("CN=billing-svc").unwrap()
            )
        );
        assert!(
            !self_signed
                .matches_tls_client_auth(&TlsClientAuthSubject::san_uri(spiffe.as_str()).unwrap())
        );

        // General-CA + SPIFFE certificate matches every configured attribute accurately.
        let pki = GeneralPkiAttrs::new()
            .with_subject_dn(Some(String::from("CN=billing-svc")))
            .with_san_dns(vec![String::from("Billing.Internal")])
            .with_san_uri(vec![
                spiffe.as_str().to_owned(),
                String::from("https://billing.example/workload"),
            ])
            .with_san_ip(vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ])
            .with_san_email(vec![String::from("svc@example.test")]);
        let verified = PresentedClientCert::new(
            thumbprint,
            CertTrust::GeneralAndSpiffe {
                spiffe: spiffe.clone(),
                pki,
            },
        );
        assert!(verified.is_ca_verified());
        assert!(verified.is_general_ca_verified());
        assert_eq!(verified.verified_spiffe_id(), Some(&spiffe));

        assert!(
            verified.matches_tls_client_auth(
                &TlsClientAuthSubject::subject_dn("CN=billing-svc").unwrap()
            )
        );
        assert!(
            !verified.matches_tls_client_auth(
                &TlsClientAuthSubject::subject_dn("CN=other-svc").unwrap()
            )
        );
        assert!(
            verified.matches_tls_client_auth(
                &TlsClientAuthSubject::san_dns("billing.internal").unwrap()
            )
        );
        assert!(verified.matches_tls_client_auth(
            &TlsClientAuthSubject::san_uri("spiffe://prod.example/ns/default/sa/api").unwrap()
        ));
        assert!(verified.matches_tls_client_auth(
            &TlsClientAuthSubject::san_uri("https://billing.example/workload").unwrap()
        ));
        assert!(!verified.matches_tls_client_auth(
            &TlsClientAuthSubject::san_uri("spiffe://staging.example/ns/default/sa/api").unwrap()
        ));
        assert!(
            verified.matches_tls_client_auth(&TlsClientAuthSubject::san_ip(IpAddr::V4(
                Ipv4Addr::new(10, 0, 0, 5)
            )))
        );
        assert!(verified.matches_tls_client_auth(
            &TlsClientAuthSubject::san_email("svc@example.test").unwrap()
        ));
        let spiffe_subject =
            TlsClientAuthSubject::san_uri("spiffe://prod.example/ns/default/sa/api").unwrap();
        assert_eq!(
            spiffe_subject.as_ref(),
            TlsClientAuthSubjectRef::Spiffe(&spiffe)
        );
        let https_subject =
            TlsClientAuthSubject::san_uri("https://billing.example/workload").unwrap();
        assert_eq!(
            https_subject.as_ref(),
            TlsClientAuthSubjectRef::SanUri("https://billing.example/workload")
        );
    }

    #[test]
    fn spiffe_only_cert_is_isolated_from_all_general_pki_subjects() {
        let thumbprint = CertThumbprint::from_bytes([0x55u8; 32]);
        let spiffe = SpiffeId::parse("spiffe://mesh.example/ns/orders/sa/worker").unwrap();
        let other_spiffe = SpiffeId::parse("spiffe://mesh.example/ns/orders/sa/other").unwrap();

        let spiffe_only =
            PresentedClientCert::new(thumbprint, CertTrust::SpiffeOnly(spiffe.clone()));

        assert!(spiffe_only.is_ca_verified());
        assert!(!spiffe_only.is_general_ca_verified());
        assert_eq!(spiffe_only.verified_spiffe_id(), Some(&spiffe));
        assert_eq!(spiffe_only.trust(), &CertTrust::SpiffeOnly(spiffe.clone()));
        assert_eq!(spiffe_only.subject_dn(), None);
        assert!(spiffe_only.san_uri().is_empty());

        // Every general PKI subject attribute must be rejected under SpiffeOnly trust.
        assert!(!spiffe_only.matches_tls_client_auth(
            &TlsClientAuthSubject::subject_dn("CN=admin-service").unwrap()
        ));
        assert!(
            !spiffe_only
                .matches_tls_client_auth(&TlsClientAuthSubject::san_dns("admin.internal").unwrap())
        );
        assert!(
            !spiffe_only.matches_tls_client_auth(&TlsClientAuthSubject::san_ip(IpAddr::V4(
                Ipv4Addr::new(10, 0, 0, 9)
            )))
        );
        assert!(!spiffe_only.matches_tls_client_auth(
            &TlsClientAuthSubject::san_email("admin@internal.example").unwrap()
        ));
        assert!(!spiffe_only.matches_tls_client_auth(
            &TlsClientAuthSubject::san_uri("https://admin.internal/client").unwrap()
        ));
        // Unverified second SPIFFE URI must also be rejected.
        assert!(!spiffe_only.matches_tls_client_auth(
            &TlsClientAuthSubject::san_uri(other_spiffe.as_str()).unwrap()
        ));
        // Exact trust-domain-verified SPIFFE URI succeeds.
        assert!(
            spiffe_only
                .matches_tls_client_auth(&TlsClientAuthSubject::san_uri(spiffe.as_str()).unwrap())
        );

        // GeneralCa without SPIFFE verification accepts general PKI subjects and
        // falls back to san_uri for SPIFFE URIs only when verified under GeneralCa.
        let general_only = PresentedClientCert::new(
            thumbprint,
            CertTrust::GeneralCa(
                GeneralPkiAttrs::new()
                    .with_subject_dn(Some(String::from("CN=admin-service")))
                    .with_san_uri(vec![
                        spiffe.as_str().to_owned(),
                        String::from("https://admin.internal/client"),
                    ]),
            ),
        );
        assert!(general_only.is_ca_verified());
        assert!(general_only.is_general_ca_verified());
        assert_eq!(general_only.verified_spiffe_id(), None);
        assert!(general_only.matches_tls_client_auth(
            &TlsClientAuthSubject::subject_dn("CN=admin-service").unwrap()
        ));
        assert!(general_only.matches_tls_client_auth(
            &TlsClientAuthSubject::san_uri("https://admin.internal/client").unwrap()
        ));
        assert!(
            general_only
                .matches_tls_client_auth(&TlsClientAuthSubject::san_uri(spiffe.as_str()).unwrap())
        );
    }

    #[test]
    fn thumbprint_set_bounds_and_constant_time_lookup() {
        assert_eq!(
            ClientCertThumbprintSet::new(Vec::new()),
            Err(CertThumbprintSetError::Empty)
        );
        let t1 = CertThumbprint::from_bytes([1u8; 32]);
        let t2 = CertThumbprint::from_bytes([2u8; 32]);
        assert_eq!(
            ClientCertThumbprintSet::new(vec![t1, t1]),
            Err(CertThumbprintSetError::Duplicate)
        );
        let nine: Vec<CertThumbprint> = (0u8..9)
            .map(|i| CertThumbprint::from_bytes([i; 32]))
            .collect();
        assert_eq!(
            ClientCertThumbprintSet::new(nine),
            Err(CertThumbprintSetError::TooMany)
        );

        let set = ClientCertThumbprintSet::new(vec![t1, t2]).unwrap();
        assert!(set.contains(&t1));
        assert!(set.contains(&t2));
        assert!(!set.contains(&CertThumbprint::from_bytes([3u8; 32])));
    }

    #[test]
    fn presented_client_cert_enforces_not_after_expiry() {
        let thumb = CertThumbprint::from_bytes([0x55; 32]);
        let exp = Timestamp::from_millis(1_700_000_060_000);
        let cert = PresentedClientCert::new(thumb, CertTrust::GeneralCa(GeneralPkiAttrs::new()))
            .with_not_after(Some(exp));
        assert_eq!(cert.not_after(), Some(exp));
        assert!(!cert.is_expired_at(Timestamp::from_millis(1_700_000_059_999)));
        assert!(cert.is_expired_at(exp));
        assert!(cert.is_expired_at(Timestamp::from_millis(1_700_000_060_001)));

        let unbounded =
            PresentedClientCert::new(thumb, CertTrust::GeneralCa(GeneralPkiAttrs::new()));
        assert_eq!(unbounded.not_after(), None);
        assert!(!unbounded.is_expired_at(exp));
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_round_trip_cert_thumbprint(raw in any::<[u8; 32]>()) {
            let thumb = CertThumbprint::from_bytes(raw);
            let encoded = thumb.encode();
            prop_assert_eq!(encoded.len(), CERT_THUMBPRINT_ENCODED_LEN);
            prop_assert_eq!(CertThumbprint::parse(&encoded), Ok(thumb));
        }
    }
}
