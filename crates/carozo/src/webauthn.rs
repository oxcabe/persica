//! W3C WebAuthn resident passkey domain types, pure verification routines, and
//! registration and authentication driving ports.
//!
//! This module implements pure-Rust verification for resident (discoverable)
//! WebAuthn passkeys backed by `ES256` (NIST P-256) and `Ed25519` (`EdDSA`)
//! keys. It performs zero input or output, reads no host clock or randomness,
//! and enforces strict bounds on `clientDataJSON`, `authenticatorData`,
//! `attestationObject`, and credential identifiers.
//!
//! # Security invariant
//!
//! Every `clientDataJSON` buffer passes duplicate-key-free JSON parsing with a
//! four-kibibyte ceiling, constant-time challenge comparison, exact origin
//! membership in [`WebAuthnPolicy`], and rejection of `crossOrigin: true`.
//! For each `authenticatorData` buffer, the verifier checks the Relying Party
//! identifier digest in constant time, requires the User Presence flag (`UP`),
//! and checks CBOR extensions against the Extension Data flag (`ED`).
//! Only a verified assertion establishes [`AuthStrength`]. Failed
//! assertions count against [`crate::AttemptLimiter`], and regressed
//! authenticator signature counters emit [`AuditEvent::PasskeyCloned`] and
//! refuse admission.

use core::net::Ipv4Addr;
use core::str::FromStr as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use subtle::ConstantTimeEq as _;
use thiserror::Error;

use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::authorize::AuthorizationError;
use crate::caps::{WebAuthnAuthCaps, WebAuthnEnrollCaps};
use crate::cbor::{self, CborValue};
use crate::cose::{CoseKeyError, PasskeyAlgorithm, PasskeyPublicKey, parse_cose_key_prefix};
use crate::digest::SessionHash;
use crate::fault::Fault;
use crate::json_strict::parse_unique_json_object;
use crate::mfa::{Acr, AuthStrength, ChallengeId, PendingChallenge, WebAuthnChallenge};
use crate::outcome::{ErrorCode, ProtocolError};
use crate::port::{
    AdmissionRequest, Attempts, Creation, ParkedSignInStatus, Recognized, Retrieved,
};
use crate::principal::{PrincipalId, PrincipalName};
use crate::session::ParkedHandle;
use crate::signin::ConsentView;
use crate::time::Timestamp;
use crate::uri;

/// Maximum length of a WebAuthn credential identifier, in bytes (W3C WebAuthn
/// section 5.3).
pub const MAX_CREDENTIAL_ID_BYTES: usize = 1_023;

/// Maximum length of an unpadded base64url-encoded [`PasskeyCredentialId`].
const MAX_CREDENTIAL_ID_BASE64URL_LEN: usize = 1_364;

/// Maximum accepted `clientDataJSON` byte length.
pub const MAX_CLIENT_DATA_JSON_BYTES: usize = 4_096;

/// Maximum accepted `authenticatorData` byte length.
pub const MAX_AUTHENTICATOR_DATA_BYTES: usize = 16_384;

/// Maximum accepted WebAuthn assertion signature byte length (covers ES256 DER
/// and Ed25519 signatures with margin).
const MAX_SIGNATURE_BYTES: usize = 256;

/// Maximum length of a passkey display label, in Unicode scalar values.
pub const MAX_PASSKEY_LABEL_CHARS: usize = 128;

/// Maximum length of a Relying Party display name, in bytes.
pub const MAX_RP_NAME_BYTES: usize = 128;

/// Maximum length of a Relying Party domain identifier, in bytes (RFC 1035).
const MAX_RP_ID_BYTES: usize = 253;

/// Maximum length of one DNS label inside a Relying Party identifier, in bytes.
const MAX_DNS_LABEL_BYTES: usize = 63;

/// Maximum number of exact allowed HTTPS origins in [`WebAuthnPolicy`].
pub const MAX_ALLOWED_ORIGINS: usize = 16;

/// Fixed header length of `authenticatorData`: 32-byte `rpIdHash`, 1-byte
/// flags, and 4-byte big-endian `signCount`.
const MIN_AUTH_DATA_LEN: usize = 37;

/// Length of the authenticator attestation globally unique identifier (AAGUID).
const AAGUID_LEN: usize = 16;

/// Offset in `authenticatorData` where the 2-byte big-endian credential ID
/// length begins (37-byte header plus 16-byte AAGUID).
const CRED_ID_LEN_OFFSET: usize = MIN_AUTH_DATA_LEN + AAGUID_LEN;

/// Offset in `authenticatorData` where the credential identifier bytes begin.
const CRED_ID_OFFSET: usize = CRED_ID_LEN_OFFSET + 2;

/// User Presence (`UP`) flag bit in `authenticatorData` (bit 0).
const FLAG_UP: u8 = 0x01;

/// User Verified (`UV`) flag bit in `authenticatorData` (bit 2).
const FLAG_UV: u8 = 0x04;

/// Attested Credential Data (`AT`) flag bit in `authenticatorData` (bit 6).
const FLAG_AT: u8 = 0x40;

/// Extension Data (`ED`) flag bit in `authenticatorData` (bit 7).
const FLAG_ED: u8 = 0x80;

/// Expected `clientDataJSON.type` value during registration ceremonies.
const CLIENT_DATA_TYPE_CREATE: &str = "webauthn.create";

/// Expected `clientDataJSON.type` value during authentication ceremonies.
const CLIENT_DATA_TYPE_GET: &str = "webauthn.get";

/// A validated WebAuthn passkey credential identifier.
///
/// # Security invariant
///
/// Always holds between 1 and [`MAX_CREDENTIAL_ID_BYTES`] bytes. Base64url
/// parsing enforces strict canonical unpadded encoding so one credential
/// identifier has exactly one accepted text representation.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PasskeyCredentialId(Vec<u8>);

impl PasskeyCredentialId {
    /// Wraps raw credential identifier bytes when length lies in `1..=1023`.
    ///
    /// # Security invariant
    ///
    /// Rejects empty and oversized byte sequences so downstream storage and
    /// lookup operations stay strictly bounded.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL_ID_BYTES {
            return None;
        }
        Some(Self(bytes))
    }

    /// Parses a canonical unpadded base64url credential identifier.
    ///
    /// # Security invariant
    ///
    /// Checks the encoded length ceiling before decoding, refuses padding or
    /// non-base64url bytes, and verifies canonical re-encoding so alternate
    /// trailing-bit spellings cannot bypass deduplication or path routing.
    #[must_use]
    pub fn parse_base64url(value: &str) -> Option<Self> {
        if value.is_empty() || value.len() > MAX_CREDENTIAL_ID_BASE64URL_LEN {
            return None;
        }
        let decoded = URL_SAFE_NO_PAD.decode(value).ok()?;
        let id = Self::from_bytes(decoded)?;
        if id.encode_base64url() != value {
            return None;
        }
        Some(id)
    }

    /// Encodes the credential identifier as canonical unpadded base64url.
    ///
    /// # Security invariant
    ///
    /// Emits only URL-safe base64 characters (`[A-Za-z0-9_-]`) without padding.
    #[must_use]
    pub fn encode_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.0)
    }

    /// Returns the raw credential identifier byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// An enrolled WebAuthn passkey credential owned by one principal.
///
/// # Security invariant
///
/// Binds one validated [`PasskeyCredentialId`], one owning [`PrincipalId`], one
/// validated [`PasskeyPublicKey`], the monotonic 32-bit `sign_count`, audit
/// timestamps, and a bounded printable UTF-8 label containing no control
/// characters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyCredential {
    credential_id: PasskeyCredentialId,
    principal_id: PrincipalId,
    public_key: PasskeyPublicKey,
    sign_count: u32,
    created_at: Timestamp,
    last_used_at: Option<Timestamp>,
    label: String,
}

impl PasskeyCredential {
    /// Constructs a validated passkey credential record.
    ///
    /// Returns `None` when `label` exceeds [`MAX_PASSKEY_LABEL_CHARS`] Unicode
    /// scalar values or contains any control character.
    ///
    /// # Security invariant
    ///
    /// Enforces the label length and printable-character bounds at construction
    /// time so control characters cannot reach storage or administrative views.
    #[must_use]
    pub fn new(
        credential_id: PasskeyCredentialId,
        principal_id: PrincipalId,
        public_key: PasskeyPublicKey,
        sign_count: u32,
        created_at: Timestamp,
        last_used_at: Option<Timestamp>,
        label: &str,
    ) -> Option<Self> {
        if !is_valid_passkey_label(label) {
            return None;
        }
        Some(Self {
            credential_id,
            principal_id,
            public_key,
            sign_count,
            created_at,
            last_used_at,
            label: label.to_owned(),
        })
    }

    /// Returns the credential identifier.
    #[must_use]
    pub const fn credential_id(&self) -> &PasskeyCredentialId {
        &self.credential_id
    }

    /// Returns the owning principal identifier.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Returns the validated COSE public key.
    #[must_use]
    pub const fn public_key(&self) -> &PasskeyPublicKey {
        &self.public_key
    }

    /// Returns the COSE signature algorithm of this passkey.
    #[must_use]
    pub const fn algorithm(&self) -> PasskeyAlgorithm {
        self.public_key.algorithm()
    }

    /// Returns the stored monotonic authenticator signature counter.
    #[must_use]
    pub const fn sign_count(&self) -> u32 {
        self.sign_count
    }

    /// Returns the enrollment timestamp.
    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Returns the most recent successful assertion timestamp, when present.
    #[must_use]
    pub const fn last_used_at(&self) -> Option<Timestamp> {
        self.last_used_at
    }

    /// Returns the human-readable passkey label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }
}

/// Reports whether `label` fits within [`MAX_PASSKEY_LABEL_CHARS`] printable
/// UTF-8 scalar values with no control characters.
fn is_valid_passkey_label(label: &str) -> bool {
    let mut count = 0usize;
    for ch in label.chars() {
        if ch.is_control() {
            return false;
        }
        count += 1;
        if count > MAX_PASSKEY_LABEL_CHARS {
            return false;
        }
    }
    true
}

/// Closed outcome of atomically advancing a passkey signature counter.
///
/// # Security invariant
///
/// Distinguishes monotonic progression, suspected cloning, and missing
/// credentials without exposing stored counter values.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum SignCountOutcome {
    /// The counter progressed monotonically (or both stored and new values are
    /// zero for an authenticator without counter support) and committed.
    Updated,
    /// The submitted counter did not exceed the stored counter, indicating a
    /// possible cloned authenticator.
    Cloned,
    /// No passkey credential matched the requested identifier.
    Unknown,
}

/// The reason that [`WebAuthnPolicy::new`] refused a Relying Party policy.
///
/// # Security invariant
///
/// Carries no raw input text so startup diagnostics name the violated rule
/// without echoing unvalidated strings.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum WebAuthnPolicyError {
    /// The Relying Party identifier is not a valid lowercase domain name or
    /// `localhost`.
    #[error("the WebAuthn rp_id must be a lowercase domain name or localhost without IP literals")]
    InvalidRpId,
    /// The Relying Party display name is empty, oversized, or carries control
    /// characters.
    #[error("the WebAuthn rp_name must be a non-empty printable string of at most 128 bytes")]
    InvalidRpName,
    /// No allowed origin was configured.
    #[error("the WebAuthn allowed_origins list must contain at least one HTTPS origin")]
    EmptyAllowedOrigins,
    /// More than [`MAX_ALLOWED_ORIGINS`] allowed origins were configured.
    #[error("the WebAuthn allowed_origins list exceeds the maximum allowed count")]
    TooManyAllowedOrigins,
    /// One configured origin is not an exact lowercase `https://` origin
    /// without a path, query, fragment, trailing slash, or bare IP literal.
    #[error("each WebAuthn allowed origin must be an exact https:// domain origin")]
    InvalidOrigin,
    /// One configured origin appeared more than once.
    #[error("the WebAuthn allowed_origins list contains a duplicate origin")]
    DuplicateOrigin,
    /// One configured origin host does not match `rp_id` or a subdomain of
    /// `rp_id`.
    #[error("each WebAuthn allowed origin host must match rp_id or a subdomain of rp_id")]
    OriginHostMismatch,
}

/// Validated Relying Party configuration for WebAuthn passkey ceremonies.
///
/// # Security invariant
///
/// Enforces at construction time that `rp_id` is a lowercase domain name or
/// `localhost` (never a bare IPv4 or IPv6 literal, port, path, or whitespace),
/// `rp_name` is a non-empty printable display string, and every entry in
/// `allowed_origins` is a unique exact `https://` origin whose host matches
/// `rp_id` or a subdomain of `rp_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAuthnPolicy {
    rp_id: String,
    rp_id_hash: [u8; 32],
    rp_name: String,
    allowed_origins: Vec<String>,
}

impl WebAuthnPolicy {
    /// Builds and validates a [`WebAuthnPolicy`].
    ///
    /// # Security invariant
    ///
    /// Rejects bare IP literals, cleartext `http://` origins, origins carrying
    /// paths, queries, fragments, or trailing slashes, duplicate origins, and
    /// origins whose host does not belong to `rp_id`.
    ///
    /// # Errors
    ///
    /// Returns [`WebAuthnPolicyError`] when any field fails validation.
    pub fn new(
        rp_id: String,
        rp_name: String,
        allowed_origins: Vec<String>,
    ) -> Result<Self, WebAuthnPolicyError> {
        if !is_valid_rp_id(&rp_id) {
            return Err(WebAuthnPolicyError::InvalidRpId);
        }
        if rp_name.is_empty()
            || rp_name.len() > MAX_RP_NAME_BYTES
            || rp_name.chars().any(char::is_control)
        {
            return Err(WebAuthnPolicyError::InvalidRpName);
        }
        if allowed_origins.is_empty() {
            return Err(WebAuthnPolicyError::EmptyAllowedOrigins);
        }
        if allowed_origins.len() > MAX_ALLOWED_ORIGINS {
            return Err(WebAuthnPolicyError::TooManyAllowedOrigins);
        }

        let mut validated = Vec::with_capacity(allowed_origins.len());
        for origin in allowed_origins {
            validate_webauthn_origin(&origin, &rp_id)?;
            if validated.iter().any(|existing| existing == &origin) {
                return Err(WebAuthnPolicyError::DuplicateOrigin);
            }
            validated.push(origin);
        }

        let rp_id_hash = carozo_crypto::sha256(rp_id.as_bytes());
        Ok(Self {
            rp_id,
            rp_id_hash,
            rp_name,
            allowed_origins: validated,
        })
    }

    /// Returns the Relying Party domain identifier (`rpId`).
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Returns the Relying Party display name (`rp.name`).
    #[must_use]
    pub fn rp_name(&self) -> &str {
        &self.rp_name
    }

    /// Returns the closed list of exact allowed HTTPS origins.
    #[must_use]
    pub fn allowed_origins(&self) -> &[String] {
        &self.allowed_origins
    }

    /// Returns the SHA-256 digest of [`WebAuthnPolicy::rp_id`].
    ///
    /// # Security invariant
    ///
    /// Precomputed from the validated lowercase `rp_id` bytes for constant-time
    /// comparison against `authenticatorData[0..32]`.
    #[must_use]
    pub const fn rp_id_hash(&self) -> [u8; 32] {
        self.rp_id_hash
    }
}

/// Validates that `rp_id` is a lowercase domain name or `localhost` and never
/// a bare IPv4 or IPv6 literal, port, path, or whitespace string.
fn is_valid_rp_id(rp_id: &str) -> bool {
    if rp_id.is_empty() || rp_id.len() > MAX_RP_ID_BYTES || !rp_id.is_ascii() {
        return false;
    }
    if Ipv4Addr::from_str(rp_id).is_ok() {
        return false;
    }
    if rp_id == "localhost" {
        return true;
    }
    let mut last_label = "";
    for label in rp_id.split('.') {
        if !is_valid_lowercase_dns_label(label) {
            return false;
        }
        last_label = label;
    }
    // Reject all-numeric final labels (blocks bare numeric IPv4 shorthands).
    !last_label.bytes().all(|b| b.is_ascii_digit())
}

/// Validates one lowercase DNS label (`1..=63` ASCII bytes, `[a-z0-9-]`,
/// starting and ending with `[a-z0-9]`).
fn is_valid_lowercase_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DNS_LABEL_BYTES {
        return false;
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validates one exact `https://` WebAuthn origin and checks domain alignment
/// against `rp_id`.
fn validate_webauthn_origin(origin: &str, rp_id: &str) -> Result<(), WebAuthnPolicyError> {
    let parsed = uri::parse(origin).map_err(|_| WebAuthnPolicyError::InvalidOrigin)?;
    if parsed.scheme != "https"
        || !parsed.path.is_empty()
        || parsed.query.is_some()
        || parsed.fragment.is_some()
    {
        return Err(WebAuthnPolicyError::InvalidOrigin);
    }
    if !is_valid_rp_id(parsed.host) {
        return Err(WebAuthnPolicyError::InvalidOrigin);
    }
    let host_matches = parsed.host == rp_id
        || (parsed.host.len() > rp_id.len() + 1
            && parsed.host.ends_with(rp_id)
            && parsed.host.as_bytes()[parsed.host.len() - rp_id.len() - 1] == b'.');
    if !host_matches {
        return Err(WebAuthnPolicyError::OriginHostMismatch);
    }
    Ok(())
}

/// The reason that pure WebAuthn cryptographic or structural verification
/// refused a browser payload.
///
/// # Security invariant
///
/// No variant retains raw client data, attestation bytes, authenticator data,
/// or signature bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum WebAuthnError {
    /// `clientDataJSON` exceeds [`MAX_CLIENT_DATA_JSON_BYTES`].
    #[error("the WebAuthn clientDataJSON payload exceeds the maximum size")]
    ClientDataTooLarge,
    /// `clientDataJSON` is not valid duplicate-key-free JSON with required
    /// string fields.
    #[error("the WebAuthn clientDataJSON payload is malformed")]
    MalformedClientData,
    /// `clientDataJSON.type` does not match the expected ceremony type.
    #[error("the WebAuthn clientDataJSON type does not match the ceremony")]
    TypeMismatch,
    /// `clientDataJSON.challenge` does not match the expected single-use
    /// challenge.
    #[error("the WebAuthn clientDataJSON challenge does not match")]
    ChallengeMismatch,
    /// `clientDataJSON.origin` is not in the configured allowed origins list.
    #[error("the WebAuthn clientDataJSON origin is not allowed")]
    OriginMismatch,
    /// `clientDataJSON.crossOrigin` is `true`, which is refused.
    #[error("cross-origin WebAuthn ceremonies are not allowed")]
    CrossOriginNotAllowed,
    /// `attestationObject` is not a valid bounded CBOR map with required
    /// members.
    #[error("the WebAuthn attestationObject is malformed")]
    MalformedAttestationObject,
    /// `attestationObject.fmt` is not a supported attestation format.
    #[error("the WebAuthn attestation format is not supported")]
    UnsupportedAttestationFormat,
    /// `authenticatorData` is truncated, oversized, or has invalid flags or
    /// trailing bytes.
    #[error("the WebAuthn authenticatorData buffer is malformed")]
    MalformedAuthenticatorData,
    /// `authenticatorData.rpIdHash` does not match the configured `rp_id`.
    #[error("the WebAuthn rpIdHash does not match the Relying Party policy")]
    RpIdHashMismatch,
    /// The User Presence (`UP`) flag bit is not set.
    #[error("the WebAuthn authenticator did not assert user presence")]
    UserPresenceRequired,
    /// The Attested Credential Data (`AT`) flag bit is not set during
    /// registration.
    #[error("the WebAuthn registration authenticatorData omits attested credential data")]
    AttestedCredentialDataMissing,
    /// The credential identifier length lies outside `1..=1023`.
    #[error("the WebAuthn credential identifier length is invalid")]
    InvalidCredentialId,
    /// The embedded `COSE_Key` failed parsing or cryptographic point checks.
    #[error("the WebAuthn credential public key is invalid: {0}")]
    InvalidCoseKey(#[from] CoseKeyError),
    /// Trailing CBOR extension data disagrees with the `ED` flag or is
    /// malformed.
    #[error("the WebAuthn authenticatorData extensions are malformed")]
    MalformedExtensions,
    /// The assertion signature failed cryptographic verification.
    #[error("the WebAuthn assertion signature failed verification")]
    InvalidSignature,
}

/// Verified registration data extracted from a WebAuthn `attestationObject` and
/// `clientDataJSON`.
///
/// # Security invariant
///
/// Every field passed Relying Party hash, User Presence, Attested Credential
/// Data, CBOR, and elliptic-curve point validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRegistration {
    credential_id: PasskeyCredentialId,
    public_key: PasskeyPublicKey,
    sign_count: u32,
}

impl VerifiedRegistration {
    /// Returns the verified credential identifier.
    #[must_use]
    pub const fn credential_id(&self) -> &PasskeyCredentialId {
        &self.credential_id
    }

    /// Returns the verified COSE public key.
    #[must_use]
    pub const fn public_key(&self) -> &PasskeyPublicKey {
        &self.public_key
    }

    /// Returns the initial authenticator signature counter.
    #[must_use]
    pub const fn sign_count(&self) -> u32 {
        self.sign_count
    }
}

/// Verified authentication assertion data extracted from WebAuthn
/// `authenticatorData`, `clientDataJSON`, and `signature`.
///
/// # Security invariant
///
/// Constructed only after `clientDataJSON` verification, Relying Party digest
/// verification, User Presence enforcement, and cryptographic signature
/// verification succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedAssertion {
    sign_count: u32,
    auth_strength: AuthStrength,
}

impl VerifiedAssertion {
    /// Returns the authenticator signature counter carried in the assertion.
    #[must_use]
    pub const fn sign_count(&self) -> u32 {
        self.sign_count
    }

    /// Returns the [`AuthStrength`] for the signed assertion. The signature
    /// proves key possession (`pop`), and `UP` indicates user presence (`user`).
    /// WebAuthn Level 2, section 6.2.3, permits treating the signed User
    /// Verified (`UV`) flag as evidence of an additional factor (`mfa`).
    /// None of these checks establishes how the authenticator protects the key.
    #[must_use]
    pub const fn auth_strength(&self) -> AuthStrength {
        self.auth_strength
    }
}

/// Verifies a WebAuthn `clientDataJSON` buffer and returns its SHA-256 digest.
///
/// # Security invariant
///
/// Enforces [`MAX_CLIENT_DATA_JSON_BYTES`], duplicate-key-free JSON object
/// decoding, exact ceremony `type` matching, constant-time challenge equality
/// against `expected_challenge`, exact membership of `origin` in `policy`, and
/// rejection of `crossOrigin: true`.
///
/// # Errors
///
/// Returns [`WebAuthnError`] when size, JSON syntax, duplicate keys, ceremony
/// type, challenge, origin, or cross-origin checks fail.
pub fn verify_client_data(
    raw_json: &[u8],
    expected_type: &str,
    expected_challenge: &WebAuthnChallenge,
    policy: &WebAuthnPolicy,
) -> Result<[u8; 32], WebAuthnError> {
    if raw_json.len() > MAX_CLIENT_DATA_JSON_BYTES {
        return Err(WebAuthnError::ClientDataTooLarge);
    }
    let map = parse_unique_json_object(raw_json).ok_or(WebAuthnError::MalformedClientData)?;

    let ceremony_type = map
        .get("type")
        .and_then(Value::as_str)
        .ok_or(WebAuthnError::MalformedClientData)?;
    if ceremony_type != expected_type {
        return Err(WebAuthnError::TypeMismatch);
    }

    let challenge = map
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or(WebAuthnError::MalformedClientData)?;
    let expected_encoded = expected_challenge.encode();
    if !bool::from(challenge.as_bytes().ct_eq(expected_encoded.as_bytes())) {
        return Err(WebAuthnError::ChallengeMismatch);
    }

    let origin = map
        .get("origin")
        .and_then(Value::as_str)
        .ok_or(WebAuthnError::MalformedClientData)?;
    if !policy
        .allowed_origins()
        .iter()
        .any(|allowed| allowed == origin)
    {
        return Err(WebAuthnError::OriginMismatch);
    }

    if let Some(cross_origin) = map.get("crossOrigin") {
        match cross_origin {
            Value::Bool(true) => return Err(WebAuthnError::CrossOriginNotAllowed),
            Value::Bool(false) | Value::Null => {}
            _ => return Err(WebAuthnError::MalformedClientData),
        }
    }

    Ok(carozo_crypto::sha256(raw_json))
}

/// Verifies a WebAuthn registration response (`attestationObject` and
/// `clientDataJSON`) and extracts the attested credential.
///
/// # Security invariant
///
/// Validates `clientDataJSON` for `"webauthn.create"`, decodes
/// `attestationObject` via bounded deterministic CBOR, verifies `rpIdHash` in
/// constant time, requires both `UP` and `AT` flags, parses and validates the
/// embedded `COSE_Key` point, and enforces strict CBOR extension agreement with
/// the `ED` flag.
///
/// # Errors
///
/// Returns [`WebAuthnError`] when client data, CBOR attestation structure,
/// authenticator data, credential identifier, `COSE_Key`, or extensions fail
/// validation.
pub fn verify_registration_response(
    attestation_object: &[u8],
    client_data_json: &[u8],
    expected_challenge: &WebAuthnChallenge,
    policy: &WebAuthnPolicy,
) -> Result<VerifiedRegistration, WebAuthnError> {
    let _client_data_hash = verify_client_data(
        client_data_json,
        CLIENT_DATA_TYPE_CREATE,
        expected_challenge,
        policy,
    )?;

    let attestation = cbor::decode_exact(attestation_object)
        .map_err(|_| WebAuthnError::MalformedAttestationObject)?;
    if attestation.as_map().is_none() {
        return Err(WebAuthnError::MalformedAttestationObject);
    }

    let fmt = attestation
        .map_get_text("fmt")
        .and_then(CborValue::as_text)
        .ok_or(WebAuthnError::MalformedAttestationObject)?;
    match fmt {
        "none" | "packed" | "fido-u2f" | "apple" | "tpm" | "android-key" | "android-safetynet" => {}
        _ => return Err(WebAuthnError::UnsupportedAttestationFormat),
    }

    let att_stmt_entries = attestation
        .map_get_text("attStmt")
        .and_then(CborValue::as_map)
        .ok_or(WebAuthnError::MalformedAttestationObject)?;
    if fmt == "none" && !att_stmt_entries.is_empty() {
        return Err(WebAuthnError::MalformedAttestationObject);
    }

    let auth_data = attestation
        .map_get_text("authData")
        .and_then(CborValue::as_bytes)
        .ok_or(WebAuthnError::MalformedAttestationObject)?;

    if auth_data.len() < MIN_AUTH_DATA_LEN || auth_data.len() > MAX_AUTHENTICATOR_DATA_BYTES {
        return Err(WebAuthnError::MalformedAuthenticatorData);
    }
    if !bool::from(auth_data[..32].ct_eq(&policy.rp_id_hash())) {
        return Err(WebAuthnError::RpIdHashMismatch);
    }

    let flags = auth_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err(WebAuthnError::UserPresenceRequired);
    }
    if (flags & FLAG_AT) == 0 {
        return Err(WebAuthnError::AttestedCredentialDataMissing);
    }

    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

    if auth_data.len() < CRED_ID_OFFSET {
        return Err(WebAuthnError::MalformedAuthenticatorData);
    }
    let cred_id_len = usize::from(u16::from_be_bytes([
        auth_data[CRED_ID_LEN_OFFSET],
        auth_data[CRED_ID_LEN_OFFSET + 1],
    ]));
    if cred_id_len == 0 || cred_id_len > MAX_CREDENTIAL_ID_BYTES {
        return Err(WebAuthnError::InvalidCredentialId);
    }

    let cose_offset = CRED_ID_OFFSET
        .checked_add(cred_id_len)
        .ok_or(WebAuthnError::MalformedAuthenticatorData)?;
    if cose_offset >= auth_data.len() {
        return Err(WebAuthnError::MalformedAuthenticatorData);
    }

    let credential_id =
        PasskeyCredentialId::from_bytes(auth_data[CRED_ID_OFFSET..cose_offset].to_vec())
            .ok_or(WebAuthnError::InvalidCredentialId)?;
    let (public_key, tail) = parse_cose_key_prefix(&auth_data[cose_offset..])?;

    validate_extensions(flags, tail)?;

    Ok(VerifiedRegistration {
        credential_id,
        public_key,
        sign_count,
    })
}

/// Verifies a WebAuthn authentication assertion (`authenticatorData`,
/// `clientDataJSON`, and `signature`) against a stored [`PasskeyPublicKey`].
///
/// # Security invariant
///
/// Validates `clientDataJSON` for `"webauthn.get"`, checks `rpIdHash` in
/// constant time, enforces the User Presence (`UP`) flag, verifies the
/// cryptographic signature over `authenticatorData || SHA-256(clientDataJSON)`,
/// and maps the User Verified (`UV`) flag to [`AuthStrength::passkey_user_verified`]
/// or [`AuthStrength::passkey_presence_only`].
///
/// # Errors
///
/// Returns [`WebAuthnError`] when client data, authenticator data, Relying
/// Party digest, user presence, extensions, or cryptographic signature checks
/// fail.
pub fn verify_authentication_response(
    authenticator_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8],
    expected_challenge: &WebAuthnChallenge,
    policy: &WebAuthnPolicy,
    public_key: &PasskeyPublicKey,
) -> Result<VerifiedAssertion, WebAuthnError> {
    let client_data_hash = verify_client_data(
        client_data_json,
        CLIENT_DATA_TYPE_GET,
        expected_challenge,
        policy,
    )?;

    if authenticator_data.len() < MIN_AUTH_DATA_LEN
        || authenticator_data.len() > MAX_AUTHENTICATOR_DATA_BYTES
    {
        return Err(WebAuthnError::MalformedAuthenticatorData);
    }
    if !bool::from(authenticator_data[..32].ct_eq(&policy.rp_id_hash())) {
        return Err(WebAuthnError::RpIdHashMismatch);
    }

    let flags = authenticator_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err(WebAuthnError::UserPresenceRequired);
    }
    if (flags & FLAG_AT) != 0 {
        return Err(WebAuthnError::MalformedAuthenticatorData);
    }
    validate_extensions(flags, &authenticator_data[MIN_AUTH_DATA_LEN..])?;

    let sign_count = u32::from_be_bytes([
        authenticator_data[33],
        authenticator_data[34],
        authenticator_data[35],
        authenticator_data[36],
    ]);

    let mut signed_payload = Vec::with_capacity(authenticator_data.len() + client_data_hash.len());
    signed_payload.extend_from_slice(authenticator_data);
    signed_payload.extend_from_slice(&client_data_hash);

    if !public_key.verify_assertion(&signed_payload, signature) {
        return Err(WebAuthnError::InvalidSignature);
    }

    let auth_strength = if (flags & FLAG_UV) != 0 {
        AuthStrength::passkey_user_verified()
    } else {
        AuthStrength::passkey_presence_only()
    };

    Ok(VerifiedAssertion {
        sign_count,
        auth_strength,
    })
}

/// Checks agreement between the `ED` flag bit and trailing extension bytes.
fn validate_extensions(flags: u8, tail: &[u8]) -> Result<(), WebAuthnError> {
    if (flags & FLAG_ED) == 0 {
        if !tail.is_empty() {
            return Err(WebAuthnError::MalformedExtensions);
        }
        return Ok(());
    }
    if tail.is_empty() {
        return Err(WebAuthnError::MalformedExtensions);
    }
    let decoded = cbor::decode_exact(tail).map_err(|_| WebAuthnError::MalformedExtensions)?;
    if decoded.as_map().is_none() {
        return Err(WebAuthnError::MalformedExtensions);
    }
    Ok(())
}

/// Options returned by [`begin_registration`] to drive
/// `navigator.credentials.create()` in the browser.
///
/// # Security invariant
///
/// Carries only server-minted challenge material, configured Relying Party
/// metadata, authenticated principal metadata, and previously enrolled
/// credential identifiers for duplicate exclusion. Both `challenge_id` and
/// `challenge` redact themselves in [`core::fmt::Debug`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAuthnRegOptions {
    challenge_id: ChallengeId,
    challenge: WebAuthnChallenge,
    rp_id: String,
    rp_name: String,
    user_id: PrincipalId,
    user_name: PrincipalName,
    user_display_name: String,
    exclude_credential_ids: Vec<PasskeyCredentialId>,
}

impl WebAuthnRegOptions {
    /// Returns the single-use challenge identifier required to finish
    /// registration.
    #[must_use]
    pub const fn challenge_id(&self) -> &ChallengeId {
        &self.challenge_id
    }

    /// Returns the 256-bit WebAuthn challenge value.
    #[must_use]
    pub const fn challenge(&self) -> &WebAuthnChallenge {
        &self.challenge
    }

    /// Returns the Relying Party domain identifier (`rp.id`).
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Returns the Relying Party display name (`rp.name`).
    #[must_use]
    pub fn rp_name(&self) -> &str {
        &self.rp_name
    }

    /// Returns the authenticated principal identifier (`user.id`).
    #[must_use]
    pub const fn user_id(&self) -> &PrincipalId {
        &self.user_id
    }

    /// Returns the authenticated principal identifier encoded as unpadded
    /// base64url for WebAuthn `PublicKeyCredentialUserEntity.id`.
    #[must_use]
    pub fn user_id_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.user_id.as_str().as_bytes())
    }

    /// Returns the authenticated principal login name (`user.name`).
    #[must_use]
    pub const fn user_name(&self) -> &PrincipalName {
        &self.user_name
    }

    /// Returns the authenticated principal display name (`user.displayName`).
    #[must_use]
    pub fn user_display_name(&self) -> &str {
        &self.user_display_name
    }

    /// Returns already-enrolled credential identifiers for `excludeCredentials`.
    #[must_use]
    pub fn exclude_credential_ids(&self) -> &[PasskeyCredentialId] {
        &self.exclude_credential_ids
    }
}

/// Outcome of starting a WebAuthn passkey registration ceremony.
///
/// # Security invariant
///
/// Separates unauthenticated sessions from freshly minted registration options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebAuthnRegBeginOutcome {
    /// The session digest named no live authenticated session.
    Unauthenticated,
    /// A single-use registration challenge was persisted and options are ready.
    Options(WebAuthnRegOptions),
}

/// Input submitted by the browser to finish passkey registration.
///
/// # Security invariant
///
/// Every field is validated inside [`finish_registration`] before any storage
/// mutation occurs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAuthnRegFinishInput {
    /// Single-use challenge identifier returned by [`begin_registration`].
    pub challenge_id: ChallengeId,
    /// Raw CBOR-encoded `attestationObject` bytes from the authenticator.
    pub attestation_object: Vec<u8>,
    /// Raw UTF-8 `clientDataJSON` bytes from the browser.
    pub client_data_json: Vec<u8>,
    /// Optional human-readable label (at most 128 printable UTF-8 characters).
    pub label: String,
}

impl WebAuthnRegFinishInput {
    /// Parses a registration finish submission from unpadded base64url wire
    /// fields with strict length ceilings before decoding.
    ///
    /// # Security invariant
    ///
    /// Refuses oversized strings before allocation and rejects malformed
    /// base64url or challenge identifiers.
    #[must_use]
    pub fn from_base64url(
        challenge_id: &str,
        attestation_object: &str,
        client_data_json: &str,
        label: String,
    ) -> Option<Self> {
        let challenge_id = ChallengeId::parse(challenge_id)?;
        let attestation_object =
            decode_base64url_bounded(attestation_object, cbor::MAX_CBOR_BYTES)?;
        let client_data_json =
            decode_base64url_bounded(client_data_json, MAX_CLIENT_DATA_JSON_BYTES)?;
        Some(Self {
            challenge_id,
            attestation_object,
            client_data_json,
            label,
        })
    }
}

/// Outcome of finishing a WebAuthn passkey registration ceremony.
///
/// # Security invariant
///
/// Refusals collapse malformed payloads, mismatched challenges, and duplicate
/// credentials into one unit variant while persisting an audit event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebAuthnRegFinishOutcome {
    /// The session digest named no live authenticated session.
    Unauthenticated,
    /// The registration response failed validation or named a duplicate
    /// credential identifier.
    Refused,
    /// The passkey credential committed atomically.
    Enrolled {
        /// Identifier of the newly enrolled passkey credential.
        credential_id: PasskeyCredentialId,
    },
}

/// W3C WebAuthn `userVerification` requirement signaled to the browser during
/// a passkey authentication ceremony.
///
/// # Security invariant
///
/// Derived directly from the parked authorization request's `required_acr`
/// requirement: `Required` when `urn:carozo:acr:2` is demanded and `Preferred`
/// otherwise.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum UserVerificationRequirement {
    /// Request user verification when available without rejecting
    /// presence-only authenticators.
    Preferred,
    /// Require user verification so the authenticator asserts `UV=true` for
    /// step-up authentication (`urn:carozo:acr:2`).
    Required,
}

impl UserVerificationRequirement {
    /// Returns the W3C WebAuthn wire spelling (`"preferred"` or `"required"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            UserVerificationRequirement::Preferred => "preferred",
            UserVerificationRequirement::Required => "required",
        }
    }
}

/// Options returned by [`begin_authentication`] to drive discoverable
/// `navigator.credentials.get()` in the browser.
///
/// # Security invariant
///
/// Carries only the server-minted challenge identifier, 256-bit challenge,
/// configured Relying Party domain identifier, and derived user verification
/// requirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAuthnAuthOptions {
    challenge_id: ChallengeId,
    challenge: WebAuthnChallenge,
    rp_id: String,
    user_verification: UserVerificationRequirement,
}

impl WebAuthnAuthOptions {
    /// Returns the single-use challenge identifier required to finish
    /// authentication.
    #[must_use]
    pub const fn challenge_id(&self) -> &ChallengeId {
        &self.challenge_id
    }

    /// Returns the 256-bit WebAuthn challenge value.
    #[must_use]
    pub const fn challenge(&self) -> &WebAuthnChallenge {
        &self.challenge
    }

    /// Returns the Relying Party domain identifier (`rpId`).
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Returns the W3C WebAuthn `userVerification` requirement for this
    /// ceremony.
    #[must_use]
    pub const fn user_verification(&self) -> UserVerificationRequirement {
        self.user_verification
    }
}

/// Outcome of starting a WebAuthn passkey authentication ceremony.
///
/// # Security invariant
///
/// Refuses unknown, expired, or already-advanced parked handles without
/// minting or persisting a ceremony challenge, and returns freshly minted
/// server options only for a live handle awaiting sign-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebAuthnAuthBeginOutcome {
    /// A single-use authentication challenge was persisted and options are
    /// ready.
    Options(WebAuthnAuthOptions),
    /// The parked authorization handle is unknown, expired, or not awaiting
    /// sign-in, so no challenge was stored.
    Refused,
}

/// Input submitted by the browser to finish passkey authentication.
///
/// # Security invariant
///
/// All bytes are validated against the consumed single-use challenge and stored
/// public key before any session admission runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAuthnAuthFinishInput {
    /// Single-use challenge identifier returned by [`begin_authentication`].
    pub challenge_id: ChallengeId,
    /// Identifier of the resident passkey credential asserted by the
    /// authenticator.
    pub credential_id: PasskeyCredentialId,
    /// Raw `authenticatorData` bytes returned by the authenticator.
    pub authenticator_data: Vec<u8>,
    /// Raw UTF-8 `clientDataJSON` bytes returned by the browser.
    pub client_data_json: Vec<u8>,
    /// Raw signature bytes (DER ECDSA for `ES256`, 64-byte RFC 8032 for
    /// `Ed25519`).
    pub signature: Vec<u8>,
}

impl WebAuthnAuthFinishInput {
    /// Parses an authentication finish submission from unpadded base64url wire
    /// fields with strict length ceilings before decoding.
    ///
    /// # Security invariant
    ///
    /// Refuses oversized strings before allocation and enforces canonical
    /// base64url decoding on challenge and credential identifiers.
    #[must_use]
    pub fn from_base64url(
        challenge_id: &str,
        credential_id: &str,
        authenticator_data: &str,
        client_data_json: &str,
        signature: &str,
    ) -> Option<Self> {
        let challenge_id = ChallengeId::parse(challenge_id)?;
        let credential_id = PasskeyCredentialId::parse_base64url(credential_id)?;
        let authenticator_data =
            decode_base64url_bounded(authenticator_data, MAX_AUTHENTICATOR_DATA_BYTES)?;
        let client_data_json =
            decode_base64url_bounded(client_data_json, MAX_CLIENT_DATA_JSON_BYTES)?;
        let signature = decode_base64url_bounded(signature, MAX_SIGNATURE_BYTES)?;
        Some(Self {
            challenge_id,
            credential_id,
            authenticator_data,
            client_data_json,
            signature,
        })
    }
}

/// Decodes an unpadded base64url string bounded to `max_bytes` decoded bytes.
fn decode_base64url_bounded(value: &str, max_bytes: usize) -> Option<Vec<u8>> {
    if value.is_empty() {
        return None;
    }
    let max_encoded = max_bytes.div_ceil(3).saturating_mul(4);
    if value.len() > max_encoded {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(value).ok()?;
    if decoded.is_empty() || decoded.len() > max_bytes {
        return None;
    }
    Some(decoded)
}

/// Outcome of finishing a WebAuthn passkey authentication ceremony.
///
/// # Security invariant
///
/// Mirrors [`crate::SigninOutcome`] by returning a [`ConsentView`] only after
/// cryptographic verification, monotonic counter advancement, and atomic
/// session admission commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebAuthnAuthFinishOutcome {
    /// The passkey assertion verified and admitted the session to the consent
    /// step.
    Consent(ConsentView),
    /// The passkey assertion verified, but its resulting authentication
    /// strength did not satisfy the RFC 9470 `acr_values` requirement of the
    /// parked request, so the user agent must be redirected back to the client
    /// with `error=unmet_authentication_requirements`.
    Redirected(AuthorizationError),
    /// The ceremony failed verification, counter checks, or handle admission.
    Refused,
    /// The principal's unified attempt window is exhausted until `until`.
    Limited {
        /// Instant at which the attempt window admits another attempt.
        until: Timestamp,
    },
}

impl WebAuthnAuthFinishOutcome {
    /// Returns the authorization error redirect when the authentication
    /// strength did not satisfy the requested step-up level, and `None` for
    /// every other case.
    #[must_use]
    pub fn redirected(self) -> Option<AuthorizationError> {
        match self {
            WebAuthnAuthFinishOutcome::Redirected(error) => Some(error),
            WebAuthnAuthFinishOutcome::Consent(_)
            | WebAuthnAuthFinishOutcome::Refused
            | WebAuthnAuthFinishOutcome::Limited { .. } => None,
        }
    }

    /// Reports whether the outcome redirects back to the client with an
    /// authorization error.
    #[must_use]
    pub const fn is_redirected(&self) -> bool {
        matches!(self, WebAuthnAuthFinishOutcome::Redirected(_))
    }
}

/// Begins a WebAuthn passkey registration ceremony for the principal owning
/// `session`.
///
/// # Security invariant
///
/// Validates the live session first, resolves the principal and existing
/// passkeys for `excludeCredentials`, requires an `Acr::Level2` session when
/// the principal already holds one or more enrolled passkeys (emitting
/// [`AuditEvent::PasskeyRefused`] on unmet step-up), mints a fresh 128-bit
/// challenge identifier and 256-bit WebAuthn challenge, and binds the pending
/// challenge strictly to the authenticated principal.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] if `sessions`, `principals`, `passkeys`,
/// `challenges`, or `entropy` fails, or [`Fault::Invariant`] if a timestamp
/// overflows or a minted challenge identifier collides.
pub async fn begin_registration(
    caps: &WebAuthnEnrollCaps<'_>,
    session: SessionHash,
) -> Result<Decision<WebAuthnRegBeginOutcome>, Fault> {
    let session_expires_at =
        caps.now
            .checked_add(caps.policy.session_lifetime())
            .ok_or(Fault::invariant(
                "the session expiry leaves the representable range",
            ))?;
    let Recognized::Live(live) = caps
        .sessions
        .touch(session, caps.now, session_expires_at)
        .await
        .map_err(|_| Fault::unavailable("sessions"))?
    else {
        return Ok(Decision::granted(
            WebAuthnRegBeginOutcome::Unauthenticated,
            AuditTrail::empty(),
        ));
    };

    let Some(principal) = caps
        .principals
        .find(live.principal().clone())
        .await
        .map_err(|_| Fault::unavailable("principal_lookup"))?
    else {
        return Ok(Decision::granted(
            WebAuthnRegBeginOutcome::Unauthenticated,
            AuditTrail::empty(),
        ));
    };

    let existing = caps
        .passkeys
        .list_passkeys(principal.id().clone())
        .await
        .map_err(|_| Fault::unavailable("passkey_store"))?;
    if !existing.is_empty() && live.auth_strength().acr() < Acr::Level2 {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::passkey_refused());
        return Ok(Decision::granted(
            WebAuthnRegBeginOutcome::Unauthenticated,
            audit,
        ));
    }
    let exclude_credential_ids: Vec<PasskeyCredentialId> = existing
        .into_iter()
        .map(|cred| cred.credential_id)
        .collect();

    let challenge_id = caps.entropy.challenge_id().map_err(Fault::Unavailable)?;
    let challenge = caps
        .entropy
        .webauthn_challenge()
        .map_err(Fault::Unavailable)?;
    let challenge_expires_at = caps
        .now
        .checked_add(caps.policy.parked_request_lifetime())
        .ok_or(Fault::invariant(
            "the registration challenge expiry leaves the representable range",
        ))?;

    let pending = PendingChallenge::WebAuthnRegistration {
        principal: principal.id().clone(),
        challenge: challenge.clone(),
    };
    match caps
        .challenges
        .store_challenge(
            challenge_id.clone(),
            pending,
            caps.now,
            challenge_expires_at,
        )
        .await
        .map_err(|_| Fault::unavailable("challenge_store"))?
    {
        Creation::Created => {}
        Creation::Duplicate => {
            return Err(Fault::invariant(
                "a freshly minted registration challenge identifier collided",
            ));
        }
    }

    let user_display_name = principal
        .profile()
        .display_name()
        .unwrap_or_else(|| principal.name().as_str())
        .to_owned();

    Ok(Decision::granted(
        WebAuthnRegBeginOutcome::Options(WebAuthnRegOptions {
            challenge_id,
            challenge,
            rp_id: caps.webauthn.rp_id().to_owned(),
            rp_name: caps.webauthn.rp_name().to_owned(),
            user_id: principal.id().clone(),
            user_name: principal.name().clone(),
            user_display_name,
            exclude_credential_ids,
        }),
        AuditTrail::empty(),
    ))
}

/// Finishes a WebAuthn passkey registration ceremony and persists the verified
/// credential atomically.
///
/// # Security invariant
///
/// Requires a live session and enforces `Acr::Level2` before consuming the
/// challenge whenever the principal already holds an enrolled passkey.
/// Consumes the registration challenge atomically so each challenge admits at
/// most one attempt, verifies principal binding, verifies `attestationObject`
/// and `clientDataJSON` against `caps.webauthn`, refuses duplicate credential
/// identifiers, and records either [`AuditEvent::PasskeyEnrolled`] or
/// [`AuditEvent::PasskeyRefused`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] if `sessions`, `challenges`, or `passkeys`
/// fails, or [`Fault::Invariant`] if a timestamp overflows.
pub async fn finish_registration(
    caps: &WebAuthnEnrollCaps<'_>,
    session: SessionHash,
    input: WebAuthnRegFinishInput,
) -> Result<Decision<WebAuthnRegFinishOutcome>, Fault> {
    let session_expires_at =
        caps.now
            .checked_add(caps.policy.session_lifetime())
            .ok_or(Fault::invariant(
                "the session expiry leaves the representable range",
            ))?;
    let Recognized::Live(live) = caps
        .sessions
        .touch(session, caps.now, session_expires_at)
        .await
        .map_err(|_| Fault::unavailable("sessions"))?
    else {
        return Ok(Decision::granted(
            WebAuthnRegFinishOutcome::Unauthenticated,
            AuditTrail::empty(),
        ));
    };

    let existing = caps
        .passkeys
        .list_passkeys(live.principal().clone())
        .await
        .map_err(|_| Fault::unavailable("passkey_store"))?;
    if !existing.is_empty() && live.auth_strength().acr() < Acr::Level2 {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::passkey_refused());
        return Ok(Decision::granted(
            WebAuthnRegFinishOutcome::Unauthenticated,
            audit,
        ));
    }

    if !is_valid_passkey_label(&input.label) {
        return Ok(reg_refused());
    }

    let Some(PendingChallenge::WebAuthnRegistration {
        principal,
        challenge,
    }) = caps
        .challenges
        .consume_challenge(input.challenge_id, caps.now)
        .await
        .map_err(|_| Fault::unavailable("challenge_store"))?
    else {
        return Ok(reg_refused());
    };

    if &principal != live.principal() {
        return Ok(reg_refused());
    }

    let Ok(verified) = verify_registration_response(
        &input.attestation_object,
        &input.client_data_json,
        &challenge,
        caps.webauthn,
    ) else {
        return Ok(reg_refused());
    };

    let credential_id = verified.credential_id.clone();
    let Some(credential) = PasskeyCredential::new(
        verified.credential_id,
        principal.clone(),
        verified.public_key,
        verified.sign_count,
        caps.now,
        None,
        &input.label,
    ) else {
        return Ok(reg_refused());
    };

    match caps
        .passkeys
        .register_passkey(credential)
        .await
        .map_err(|_| Fault::unavailable("passkey_store"))?
    {
        Creation::Created => {
            let mut audit = AuditTrail::empty();
            audit.push(AuditEvent::passkey_enrolled(&principal));
            Ok(Decision::granted(
                WebAuthnRegFinishOutcome::Enrolled { credential_id },
                audit,
            ))
        }
        Creation::Duplicate => Ok(reg_refused()),
    }
}

/// Begins a discoverable WebAuthn passkey authentication ceremony bound to
/// parked authorization request `handle`.
///
/// # Security invariant
///
/// Verifies through [`crate::Sessions::parked_sign_in_requirements`] that
/// `handle` names a live parked request awaiting sign-in before minting
/// entropy or calling [`crate::ChallengeStore::store_challenge`], preventing
/// unauthenticated challenge stuffing. When verified, sets
/// [`UserVerificationRequirement::Required`] for `urn:carozo:acr:2` step-up
/// requests, mints a fresh 128-bit challenge identifier and 256-bit WebAuthn
/// challenge, and stores [`PendingChallenge::WebAuthnAuthentication`] expiring
/// at the configured parked-request lifetime.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] if `sessions`, `challenges`, or `entropy`
/// fails, or [`Fault::Invariant`] if the challenge expiry overflows or a minted
/// challenge identifier collides.
pub async fn begin_authentication(
    caps: &WebAuthnAuthCaps<'_>,
    handle: ParkedHandle,
) -> Result<Decision<WebAuthnAuthBeginOutcome>, Fault> {
    let ParkedSignInStatus::Awaiting { required_acr } = caps
        .sessions
        .parked_sign_in_requirements(handle.clone(), caps.now)
        .await
        .map_err(|_| Fault::unavailable("sessions"))?
    else {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::parked_request_unknown());
        return Ok(Decision::granted(WebAuthnAuthBeginOutcome::Refused, audit));
    };
    let user_verification = if required_acr == Some(Acr::Level2) {
        UserVerificationRequirement::Required
    } else {
        UserVerificationRequirement::Preferred
    };

    let challenge_id = caps.entropy.challenge_id().map_err(Fault::Unavailable)?;
    let challenge = caps
        .entropy
        .webauthn_challenge()
        .map_err(Fault::Unavailable)?;
    let challenge_expires_at = caps
        .now
        .checked_add(caps.policy.parked_request_lifetime())
        .ok_or(Fault::invariant(
            "the authentication challenge expiry leaves the representable range",
        ))?;

    let pending = PendingChallenge::WebAuthnAuthentication {
        parked_handle: handle,
        challenge: challenge.clone(),
    };
    match caps
        .challenges
        .store_challenge(
            challenge_id.clone(),
            pending,
            caps.now,
            challenge_expires_at,
        )
        .await
        .map_err(|_| Fault::unavailable("challenge_store"))?
    {
        Creation::Created => {}
        Creation::Duplicate => {
            return Err(Fault::invariant(
                "a freshly minted authentication challenge identifier collided",
            ));
        }
    }

    Ok(Decision::granted(
        WebAuthnAuthBeginOutcome::Options(WebAuthnAuthOptions {
            challenge_id,
            challenge,
            rp_id: caps.webauthn.rp_id().to_owned(),
            user_verification,
        }),
        AuditTrail::empty(),
    ))
}

/// Finishes a discoverable WebAuthn passkey authentication ceremony and
/// atomically admits the authenticated session to the consent step.
///
/// # Security invariant
///
/// Consumes the authentication challenge atomically first, checks the unified
/// [`crate::AttemptLimiter`] before cryptographic verification so failed
/// passkey assertions count toward account lockout, verifies the assertion
/// signature against the stored [`PasskeyPublicKey`], enforces monotonic
/// signature counters (emitting [`AuditEvent::PasskeyCloned`] on regression),
/// admits the parked request with the derived [`AuthStrength`], and clears the
/// lockout counter only after admission commits.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] if `sessions`, `challenges`, `passkeys`,
/// `principals`, `attempts`, or `entropy` fails, or [`Fault::Invariant`] if a
/// timestamp overflows.
pub async fn finish_authentication(
    caps: &WebAuthnAuthCaps<'_>,
    input: WebAuthnAuthFinishInput,
) -> Result<Decision<WebAuthnAuthFinishOutcome>, Fault> {
    let Some(PendingChallenge::WebAuthnAuthentication {
        parked_handle,
        challenge,
    }) = caps
        .challenges
        .consume_challenge(input.challenge_id, caps.now)
        .await
        .map_err(|_| Fault::unavailable("challenge_store"))?
    else {
        return Ok(auth_refused());
    };

    let Some(credential) = caps
        .passkeys
        .find_passkey(input.credential_id.clone())
        .await
        .map_err(|_| Fault::unavailable("passkey_store"))?
    else {
        return Ok(auth_refused());
    };

    let Some(principal) = caps
        .principals
        .find(credential.principal_id().clone())
        .await
        .map_err(|_| Fault::unavailable("principal_lookup"))?
    else {
        return Ok(auth_refused());
    };

    if let Attempts::Exhausted { until } = caps
        .attempts
        .attempt(principal.name().clone(), caps.now)
        .await
        .map_err(|_| Fault::unavailable("attempt_limiter"))?
    {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::attempt_limited(until));
        return Ok(Decision::granted(
            WebAuthnAuthFinishOutcome::Limited { until },
            audit,
        ));
    }

    let Ok(verified) = verify_authentication_response(
        &input.authenticator_data,
        &input.client_data_json,
        &input.signature,
        &challenge,
        caps.webauthn,
        credential.public_key(),
    ) else {
        return Ok(auth_refused());
    };

    match caps
        .passkeys
        .update_passkey_sign_count(input.credential_id, verified.sign_count(), caps.now)
        .await
        .map_err(|_| Fault::unavailable("passkey_store"))?
    {
        SignCountOutcome::Updated => {}
        SignCountOutcome::Cloned => {
            let mut audit = AuditTrail::empty();
            audit.push(AuditEvent::passkey_cloned(principal.id()));
            audit.push(AuditEvent::passkey_refused());
            return Ok(Decision::granted(WebAuthnAuthFinishOutcome::Refused, audit));
        }
        SignCountOutcome::Unknown => return Ok(auth_refused()),
    }

    let session = caps.entropy.session_id().map_err(Fault::Unavailable)?;
    let next_handle = caps.entropy.parked_handle().map_err(Fault::Unavailable)?;
    let session_expires_at =
        caps.now
            .checked_add(caps.policy.session_lifetime())
            .ok_or(Fault::invariant(
                "the session expiry leaves the representable range",
            ))?;
    let parked_expires_at = caps
        .now
        .checked_add(caps.policy.parked_request_lifetime())
        .ok_or(Fault::invariant(
            "the parked request expiry leaves the representable range",
        ))?;

    let retrieved = caps
        .sessions
        .admit(AdmissionRequest {
            handle: parked_handle,
            session: SessionHash::from_id(&session),
            principal: principal.id().clone(),
            auth_strength: verified.auth_strength(),
            next_handle: next_handle.clone(),
            now: caps.now,
            session_expires_at,
            parked_expires_at,
        })
        .await
        .map_err(|_| Fault::unavailable("sessions"))?;

    let request = match retrieved {
        Retrieved::Found(request) => request,
        Retrieved::InsufficientAcr {
            request: parked,
            required_acr,
        } => {
            // The passkey assertion verified cleanly; clear lockout state on a
            // best-effort basis before redirecting with
            // `unmet_authentication_requirements`.
            let _ = caps.attempts.clear(principal.name().clone()).await;
            let mut audit = AuditTrail::empty();
            audit.push(AuditEvent::step_up_unmet(parked.client(), required_acr));
            let redirect = AuthorizationError::new(
                parked.redirect().clone(),
                ProtocolError::new(ErrorCode::UnmetAuthenticationRequirements),
                parked.state().cloned(),
                caps.issuer.clone(),
            );
            return Ok(Decision::granted(
                WebAuthnAuthFinishOutcome::Redirected(redirect),
                audit,
            ));
        }
        Retrieved::Unknown => {
            let mut audit = AuditTrail::empty();
            audit.push(AuditEvent::parked_request_unknown());
            audit.push(AuditEvent::passkey_refused());
            return Ok(Decision::granted(WebAuthnAuthFinishOutcome::Refused, audit));
        }
    };

    // Session admission has committed; clear the attempt counter on a
    // best-effort basis so a transient limiter outage never drops
    // `SigninSucceeded` on a committed sign-in.
    let _ = caps.attempts.clear(principal.name().clone()).await;

    let mut audit = AuditTrail::empty();
    audit.push(AuditEvent::passkey_verified(principal.id()));
    audit.push(AuditEvent::signin_succeeded(&principal));

    let view = ConsentView::new(
        next_handle,
        session,
        request.client().clone(),
        request.scopes().clone(),
        request.authorization_details().cloned(),
        principal.id().clone(),
    );
    Ok(Decision::granted(
        WebAuthnAuthFinishOutcome::Consent(view),
        audit,
    ))
}

/// Builds a registration refusal decision carrying [`AuditEvent::PasskeyRefused`].
fn reg_refused() -> Decision<WebAuthnRegFinishOutcome> {
    let mut audit = AuditTrail::empty();
    audit.push(AuditEvent::passkey_refused());
    Decision::granted(WebAuthnRegFinishOutcome::Refused, audit)
}

/// Builds an authentication refusal decision carrying [`AuditEvent::PasskeyRefused`].
fn auth_refused() -> Decision<WebAuthnAuthFinishOutcome> {
    let mut audit = AuditTrail::empty();
    audit.push(AuditEvent::passkey_refused());
    Decision::granted(WebAuthnAuthFinishOutcome::Refused, audit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use carozo_crypto::{Ed25519SigningKey, Es256SigningKey};

    fn sample_policy() -> WebAuthnPolicy {
        WebAuthnPolicy::new(
            String::from("localhost"),
            String::from("Local IAM"),
            vec![String::from("https://localhost:8080")],
        )
        .expect("valid localhost WebAuthn policy")
    }

    fn build_registration_attestation(
        rp_id: &str,
        flags: u8,
        sign_count: u32,
        cred_id: &[u8],
        public_key: &PasskeyPublicKey,
        extensions: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&carozo_crypto::sha256(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        auth_data.extend_from_slice(&[0_u8; AAGUID_LEN]);
        let len = u16::try_from(cred_id.len()).expect("cred id fits u16");
        auth_data.extend_from_slice(&len.to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&public_key.encode_cose());
        if let Some(ext) = extensions {
            auth_data.extend_from_slice(ext);
        }

        let map = CborValue::Map(vec![
            (
                CborValue::Text(String::from("fmt")),
                CborValue::Text(String::from("none")),
            ),
            (
                CborValue::Text(String::from("attStmt")),
                CborValue::Map(Vec::new()),
            ),
            (
                CborValue::Text(String::from("authData")),
                CborValue::Bytes(auth_data),
            ),
        ]);
        cbor::encode(&map).expect("valid attestation CBOR")
    }

    fn build_assertion_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
        let mut auth_data = Vec::with_capacity(MIN_AUTH_DATA_LEN);
        auth_data.extend_from_slice(&carozo_crypto::sha256(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        auth_data
    }

    #[test]
    fn webauthn_policy_validates_rp_id_and_https_origins() {
        let ok = WebAuthnPolicy::new(
            String::from("example.com"),
            String::from("Example IAM"),
            vec![
                String::from("https://example.com"),
                String::from("https://auth.example.com:8443"),
            ],
        )
        .expect("valid policy");
        assert_eq!(ok.rp_id(), "example.com");
        assert_eq!(ok.rp_name(), "Example IAM");
        assert_eq!(ok.rp_id_hash(), carozo_crypto::sha256(b"example.com"));

        // Reject bare IPv4, IPv6, ports, uppercase, whitespace, and slashes.
        for bad_rp in [
            "",
            "127.0.0.1",
            "[::1]",
            "::1",
            "localhost:8080",
            "Example.com",
            "example.com/path",
            "bad host",
            "12345",
        ] {
            assert_eq!(
                WebAuthnPolicy::new(
                    bad_rp.to_owned(),
                    String::from("IAM"),
                    vec![String::from("https://localhost:8080")],
                ),
                Err(WebAuthnPolicyError::InvalidRpId),
                "expected InvalidRpId for {bad_rp:?}"
            );
        }

        // Reject cleartext http, paths, trailing slashes, IP origins, and foreign hosts.
        for bad_origin in [
            "http://localhost:8080",
            "https://localhost:8080/",
            "https://localhost:8080/oauth2",
            "https://localhost:8080?x=1",
            "https://localhost:8080#frag",
            "https://127.0.0.1:8080",
            "https://[::1]:8080",
        ] {
            assert_eq!(
                WebAuthnPolicy::new(
                    String::from("localhost"),
                    String::from("IAM"),
                    vec![bad_origin.to_owned()],
                ),
                Err(WebAuthnPolicyError::InvalidOrigin),
                "expected InvalidOrigin for {bad_origin:?}"
            );
        }

        assert_eq!(
            WebAuthnPolicy::new(
                String::from("example.com"),
                String::from("IAM"),
                vec![String::from("https://notexample.com")],
            ),
            Err(WebAuthnPolicyError::OriginHostMismatch)
        );

        assert_eq!(
            WebAuthnPolicy::new(
                String::from("localhost"),
                String::from("IAM"),
                vec![
                    String::from("https://localhost:8080"),
                    String::from("https://localhost:8080"),
                ],
            ),
            Err(WebAuthnPolicyError::DuplicateOrigin)
        );
    }

    #[test]
    fn client_data_verification_rejects_duplicate_keys_cross_origin_and_mismatches() {
        let policy = sample_policy();
        let challenge = WebAuthnChallenge::from_bytes([0x42_u8; 32]);
        let ch = challenge.encode();

        let valid = format!(
            r#"{{"type":"webauthn.create","challenge":"{ch}","origin":"https://localhost:8080","crossOrigin":false}}"#
        );
        let hash = verify_client_data(valid.as_bytes(), "webauthn.create", &challenge, &policy)
            .expect("valid clientDataJSON verifies");
        assert_eq!(hash, carozo_crypto::sha256(valid.as_bytes()));

        // Duplicate origin key is refused.
        let dup = format!(
            r#"{{"type":"webauthn.create","challenge":"{ch}","origin":"https://evil.test","origin":"https://localhost:8080"}}"#
        );
        assert_eq!(
            verify_client_data(dup.as_bytes(), "webauthn.create", &challenge, &policy),
            Err(WebAuthnError::MalformedClientData)
        );

        // crossOrigin: true is refused.
        let cross = format!(
            r#"{{"type":"webauthn.create","challenge":"{ch}","origin":"https://localhost:8080","crossOrigin":true}}"#
        );
        assert_eq!(
            verify_client_data(cross.as_bytes(), "webauthn.create", &challenge, &policy),
            Err(WebAuthnError::CrossOriginNotAllowed)
        );

        // Wrong ceremony type is refused.
        assert_eq!(
            verify_client_data(valid.as_bytes(), "webauthn.get", &challenge, &policy),
            Err(WebAuthnError::TypeMismatch)
        );

        // Wrong challenge is refused.
        let wrong_ch = WebAuthnChallenge::from_bytes([0x43_u8; 32]);
        assert_eq!(
            verify_client_data(valid.as_bytes(), "webauthn.create", &wrong_ch, &policy),
            Err(WebAuthnError::ChallengeMismatch)
        );

        // Wrong origin is refused.
        let bad_origin = format!(
            r#"{{"type":"webauthn.create","challenge":"{ch}","origin":"https://evil.localhost:8080"}}"#
        );
        assert_eq!(
            verify_client_data(
                bad_origin.as_bytes(),
                "webauthn.create",
                &challenge,
                &policy
            ),
            Err(WebAuthnError::OriginMismatch)
        );

        // Oversized clientDataJSON is refused.
        let oversized = vec![b' '; MAX_CLIENT_DATA_JSON_BYTES + 1];
        assert_eq!(
            verify_client_data(&oversized, "webauthn.create", &challenge, &policy),
            Err(WebAuthnError::ClientDataTooLarge)
        );
    }

    #[test]
    fn registration_and_authentication_verify_es256_and_ed25519_and_map_uv() {
        let policy = sample_policy();
        let reg_challenge = WebAuthnChallenge::from_bytes([0x11_u8; 32]);
        let auth_challenge = WebAuthnChallenge::from_bytes([0x22_u8; 32]);

        let es_signing =
            Es256SigningKey::from_scalar([0x33_u8; 32]).expect("valid ES256 test scalar");
        let (x, y) = es_signing.public_key().coordinates();
        let es_pub = PasskeyPublicKey::es256(x, y).expect("valid ES256 passkey");

        let ed_signing = Ed25519SigningKey::from_seed([0x44_u8; 32]);
        let ed_pub = PasskeyPublicKey::ed25519(ed_signing.public_key().as_bytes())
            .expect("valid Ed25519 passkey");

        // 1. ES256 registration + UV assertion.
        let reg_client = format!(
            r#"{{"type":"webauthn.create","challenge":"{}","origin":"https://localhost:8080"}}"#,
            reg_challenge.encode()
        );
        let att_es = build_registration_attestation(
            "localhost",
            FLAG_UP | FLAG_UV | FLAG_AT,
            5,
            b"es256-cred-1",
            &es_pub,
            None,
        );
        let verified_es =
            verify_registration_response(&att_es, reg_client.as_bytes(), &reg_challenge, &policy)
                .expect("ES256 registration verifies");
        assert_eq!(verified_es.credential_id().as_bytes(), b"es256-cred-1");
        assert_eq!(verified_es.public_key(), &es_pub);
        assert_eq!(verified_es.sign_count(), 5);

        let auth_client = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://localhost:8080"}}"#,
            auth_challenge.encode()
        );
        let auth_data_uv = build_assertion_auth_data("localhost", FLAG_UP | FLAG_UV, 6);
        let mut msg = auth_data_uv.clone();
        msg.extend_from_slice(&carozo_crypto::sha256(auth_client.as_bytes()));
        let sig_es = es_signing.sign_der(&msg);
        let assertion_es = verify_authentication_response(
            &auth_data_uv,
            auth_client.as_bytes(),
            &sig_es,
            &auth_challenge,
            &policy,
            verified_es.public_key(),
        )
        .expect("ES256 UV assertion verifies");
        assert_eq!(assertion_es.sign_count(), 6);
        assert_eq!(
            assertion_es.auth_strength(),
            AuthStrength::passkey_user_verified()
        );

        // 2. Ed25519 registration with CBOR extensions + presence-only (UP, no UV) assertion.
        let ext_bytes = cbor::encode(&CborValue::Map(vec![(
            CborValue::Text(String::from("credProps")),
            CborValue::Bool(true),
        )]))
        .expect("valid extension map");
        let att_ed = build_registration_attestation(
            "localhost",
            FLAG_UP | FLAG_AT | FLAG_ED,
            0,
            b"ed25519-cred-1",
            &ed_pub,
            Some(&ext_bytes),
        );
        let verified_ed =
            verify_registration_response(&att_ed, reg_client.as_bytes(), &reg_challenge, &policy)
                .expect("Ed25519 registration with extensions verifies");
        assert_eq!(verified_ed.public_key(), &ed_pub);

        let auth_data_up = build_assertion_auth_data("localhost", FLAG_UP, 0);
        let mut msg_ed = auth_data_up.clone();
        msg_ed.extend_from_slice(&carozo_crypto::sha256(auth_client.as_bytes()));
        let sig_ed = ed_signing.sign(&msg_ed);
        let assertion_ed = verify_authentication_response(
            &auth_data_up,
            auth_client.as_bytes(),
            &sig_ed,
            &auth_challenge,
            &policy,
            verified_ed.public_key(),
        )
        .expect("Ed25519 presence-only assertion verifies");
        assert_eq!(assertion_ed.sign_count(), 0);
        assert_eq!(
            assertion_ed.auth_strength(),
            AuthStrength::passkey_presence_only()
        );

        // Reject missing UP flag, wrong rpIdHash, trailing bytes without ED, and bad signature.
        let bad_rp = build_assertion_auth_data("evil.test", FLAG_UP | FLAG_UV, 7);
        assert_eq!(
            verify_authentication_response(
                &bad_rp,
                auth_client.as_bytes(),
                &sig_es,
                &auth_challenge,
                &policy,
                &es_pub,
            ),
            Err(WebAuthnError::RpIdHashMismatch)
        );
        let no_up = build_assertion_auth_data("localhost", FLAG_UV, 7);
        assert_eq!(
            verify_authentication_response(
                &no_up,
                auth_client.as_bytes(),
                &sig_es,
                &auth_challenge,
                &policy,
                &es_pub,
            ),
            Err(WebAuthnError::UserPresenceRequired)
        );
        let mut trailing_no_ed = auth_data_up;
        trailing_no_ed.push(0x00);
        assert_eq!(
            verify_authentication_response(
                &trailing_no_ed,
                auth_client.as_bytes(),
                &sig_ed,
                &auth_challenge,
                &policy,
                &ed_pub,
            ),
            Err(WebAuthnError::MalformedExtensions)
        );
        let mut tampered_sig = sig_ed;
        tampered_sig[0] ^= 0xff;
        assert_eq!(
            verify_authentication_response(
                &build_assertion_auth_data("localhost", FLAG_UP, 0),
                auth_client.as_bytes(),
                &tampered_sig,
                &auth_challenge,
                &policy,
                &ed_pub,
            ),
            Err(WebAuthnError::InvalidSignature)
        );
    }

    #[test]
    fn credential_id_enforces_bounds_and_canonical_base64url() {
        assert!(PasskeyCredentialId::from_bytes(Vec::new()).is_none());
        assert!(PasskeyCredentialId::from_bytes(vec![1; MAX_CREDENTIAL_ID_BYTES]).is_some());
        assert!(PasskeyCredentialId::from_bytes(vec![1; MAX_CREDENTIAL_ID_BYTES + 1]).is_none());

        let id = PasskeyCredentialId::from_bytes(vec![0x01, 0x02, 0x03]).expect("valid id");
        let encoded = id.encode_base64url();
        assert_eq!(PasskeyCredentialId::parse_base64url(&encoded), Some(id));
        // Padding is refused.
        assert!(PasskeyCredentialId::parse_base64url("AQ==").is_none());
        // Non-canonical trailing bit on 1-byte input ("AB" decodes to 0x00, re-encodes as "AA").
        assert!(PasskeyCredentialId::parse_base64url("AB").is_none());
    }

    #[test]
    fn registration_rejects_omitted_att_stmt_key() {
        let policy = sample_policy();
        let challenge = WebAuthnChallenge::from_bytes([0x55_u8; 32]);
        let es_signing =
            Es256SigningKey::from_scalar([0x66_u8; 32]).expect("valid ES256 test scalar");
        let (x, y) = es_signing.public_key().coordinates();
        let es_pub = PasskeyPublicKey::es256(x, y).expect("valid ES256 passkey");

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&carozo_crypto::sha256(b"localhost"));
        auth_data.push(FLAG_UP | FLAG_AT);
        auth_data.extend_from_slice(&0_u32.to_be_bytes());
        auth_data.extend_from_slice(&[0_u8; 16]);
        let cred_id = b"cred-no-attstmt";
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&es_pub.encode_cose());

        // Omit `attStmt` completely from `attestationObject`.
        let missing_att_stmt = cbor::encode(&CborValue::Map(vec![
            (
                CborValue::Text(String::from("fmt")),
                CborValue::Text(String::from("none")),
            ),
            (
                CborValue::Text(String::from("authData")),
                CborValue::Bytes(auth_data),
            ),
        ]))
        .expect("valid CBOR map");

        let client_data = format!(
            r#"{{"type":"webauthn.create","challenge":"{}","origin":"https://localhost:8080"}}"#,
            challenge.encode()
        );
        assert_eq!(
            verify_registration_response(
                &missing_att_stmt,
                client_data.as_bytes(),
                &challenge,
                &policy,
            ),
            Err(WebAuthnError::MalformedAttestationObject)
        );
    }

    #[test]
    fn begin_authentication_refuses_unknown_expired_or_consent_handle_without_storing_challenge() {
        use crate::client::ClientType;
        use crate::entropy::Entropy;
        use crate::port::{
            AttemptLimiter, Attempts, Creation, Deletion, PasskeyStore, PortFuture,
            PrincipalLookup, Sessions as _,
        };
        use crate::principal::{Principal, PrincipalName};
        use crate::redirect::RegisteredRedirects;
        use crate::scope::Scope;
        use crate::session::{Challenge, ParkedRequest};
        use crate::test_support::{FixtureSessions, SequenceSource, block_on, default_policy};

        struct DummyPrincipals;
        impl PrincipalLookup for DummyPrincipals {
            fn resolve(&self, _n: PrincipalName) -> PortFuture<'_, Option<Principal>> {
                Box::pin(async { Ok(None) })
            }
            fn find(&self, _id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
                Box::pin(async { Ok(None) })
            }
        }
        impl PasskeyStore for DummyPrincipals {
            fn register_passkey(&self, _c: PasskeyCredential) -> PortFuture<'_, Creation> {
                Box::pin(async { Ok(Creation::Duplicate) })
            }
            fn find_passkey(
                &self,
                _c: PasskeyCredentialId,
            ) -> PortFuture<'_, Option<PasskeyCredential>> {
                Box::pin(async { Ok(None) })
            }
            fn list_passkeys(&self, _p: PrincipalId) -> PortFuture<'_, Vec<PasskeyCredential>> {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn update_passkey_sign_count(
                &self,
                _c: PasskeyCredentialId,
                _s: u32,
                _u: Timestamp,
            ) -> PortFuture<'_, SignCountOutcome> {
                Box::pin(async { Ok(SignCountOutcome::Unknown) })
            }
            fn delete_passkey(
                &self,
                _p: PrincipalId,
                _c: PasskeyCredentialId,
            ) -> PortFuture<'_, Deletion> {
                Box::pin(async { Ok(Deletion::Unknown) })
            }
        }

        struct DummyAttempts;
        impl AttemptLimiter for DummyAttempts {
            fn attempt(&self, _n: PrincipalName, _now: Timestamp) -> PortFuture<'_, Attempts> {
                Box::pin(async { Ok(Attempts::Permitted) })
            }
            fn clear(&self, _n: PrincipalName) -> PortFuture<'_, ()> {
                Box::pin(async { Ok(()) })
            }
        }

        let now = Timestamp::from_millis(1_700_000_000_000);
        let policy = default_policy();
        let webauthn = sample_policy();
        let principals = DummyPrincipals;
        let attempts = DummyAttempts;
        let sessions = FixtureSessions::new();
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let issuer = crate::issuer::Issuer::parse("https://issuer.example").unwrap();
        let caps = WebAuthnAuthCaps {
            now,
            issuer: &issuer,
            policy: &policy,
            webauthn: &webauthn,
            principals: &principals,
            passkeys: &principals,
            sessions: &sessions,
            challenges: &sessions,
            attempts: &attempts,
            entropy,
        };

        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let base_request = ParkedRequest::new(
            crate::client::ClientIdentifier::parse_protocol("sample-app").unwrap(),
            crate::authorization_details::GrantedPermissions::from_scope(
                Scope::parse("openid").unwrap(),
            )
            .unwrap(),
            Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM").unwrap(),
            redirects.matches("https://client.example/cb").unwrap(),
            None,
        );

        // 1. Unknown handle is refused with zero challenges stored and zero entropy drawn.
        let unknown = ParkedHandle::from_bytes([0x11_u8; 16]);
        let decision = block_on(begin_authentication(&caps, unknown)).expect("no fault");
        assert_eq!(
            decision.outcome.granted(),
            Some(WebAuthnAuthBeginOutcome::Refused)
        );
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::parked_request_unknown()]
        );
        assert_eq!(sessions.challenge_count(), 0);
        assert_eq!(source.calls(), 0);

        // 2. Expired handle is refused without storing a challenge.
        let expired = ParkedHandle::from_bytes([0x22_u8; 16]);
        assert_eq!(
            block_on(sessions.park(
                expired.clone(),
                base_request.clone(),
                Timestamp::from_millis(now.as_millis() - 1_000),
                now,
            ))
            .unwrap(),
            Creation::Created
        );
        let decision = block_on(begin_authentication(&caps, expired)).expect("no fault");
        assert_eq!(
            decision.outcome.granted(),
            Some(WebAuthnAuthBeginOutcome::Refused)
        );
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::parked_request_unknown()]
        );
        assert_eq!(sessions.challenge_count(), 0);
        assert_eq!(source.calls(), 0);

        // 3. Handle already at AwaitingConsent is refused without storing a challenge.
        let consent = ParkedHandle::from_bytes([0x33_u8; 16]);
        let consent_req = base_request.awaiting_consent(
            PrincipalId::parse("demo").unwrap(),
            crate::session::AuthContext::new(now, AuthStrength::password_only()),
        );
        assert_eq!(
            block_on(sessions.park(
                consent.clone(),
                consent_req,
                now,
                Timestamp::from_millis(now.as_millis() + 300_000),
            ))
            .unwrap(),
            Creation::Created
        );
        let decision = block_on(begin_authentication(&caps, consent)).expect("no fault");
        assert_eq!(
            decision.outcome.granted(),
            Some(WebAuthnAuthBeginOutcome::Refused)
        );
        assert_eq!(sessions.challenge_count(), 0);
        assert_eq!(source.calls(), 0);

        // 4. Live handle at AwaitingSignIn succeeds and persists one challenge.
        let live = ParkedHandle::from_bytes([0x44_u8; 16]);
        assert_eq!(
            block_on(sessions.park(
                live.clone(),
                base_request,
                now,
                Timestamp::from_millis(now.as_millis() + 300_000),
            ))
            .unwrap(),
            Creation::Created
        );
        let decision = block_on(begin_authentication(&caps, live)).expect("no fault");
        let Some(WebAuthnAuthBeginOutcome::Options(opts)) = decision.outcome.granted() else {
            panic!("expected WebAuthnAuthBeginOutcome::Options");
        };
        assert_eq!(
            opts.user_verification(),
            UserVerificationRequirement::Preferred
        );
        assert_eq!(sessions.challenge_count(), 1);

        // 5. Step-up handle requiring Acr::Level2 sets user_verification = Required.
        let step_up_handle = ParkedHandle::from_bytes([0x55_u8; 16]);
        let step_up_req = ParkedRequest::new(
            crate::client::ClientIdentifier::parse_protocol("sample-app").unwrap(),
            crate::authorization_details::GrantedPermissions::from_scope(
                Scope::parse("openid").unwrap(),
            )
            .unwrap(),
            Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM").unwrap(),
            redirects.matches("https://client.example/cb").unwrap(),
            None,
        )
        .with_required_acr(Some(Acr::Level2));
        assert_eq!(
            block_on(sessions.park(
                step_up_handle.clone(),
                step_up_req,
                now,
                Timestamp::from_millis(now.as_millis() + 300_000),
            ))
            .unwrap(),
            Creation::Created
        );
        let step_up_decision =
            block_on(begin_authentication(&caps, step_up_handle)).expect("no fault");
        let Some(WebAuthnAuthBeginOutcome::Options(step_up_opts)) =
            step_up_decision.outcome.granted()
        else {
            panic!("expected Options for step-up handle");
        };
        assert_eq!(
            step_up_opts.user_verification(),
            UserVerificationRequirement::Required
        );
    }

    #[test]
    fn finish_authentication_enforces_required_acr_and_redirects_on_uv_false() {
        use crate::client::ClientType;
        use crate::entropy::Entropy;
        use crate::port::{
            AttemptLimiter, Attempts, Creation, Deletion, PasskeyStore, PortFuture,
            PrincipalLookup, Sessions as _,
        };
        use crate::principal::{Principal, PrincipalName};
        use crate::redirect::RegisteredRedirects;
        use crate::scope::Scope;
        use crate::session::{Challenge, ParkedRequest};
        use crate::test_support::{FixtureSessions, SequenceSource, block_on, default_policy};
        use std::sync::Mutex;

        struct StepUpDirectory {
            principal: Principal,
            credentials: Mutex<Vec<PasskeyCredential>>,
        }
        impl PrincipalLookup for StepUpDirectory {
            fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
                let found = (self.principal.name() == &name).then(|| self.principal.clone());
                Box::pin(async move { Ok(found) })
            }
            fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
                let found = (self.principal.id() == &id).then(|| self.principal.clone());
                Box::pin(async move { Ok(found) })
            }
        }
        impl PasskeyStore for StepUpDirectory {
            fn register_passkey(&self, cred: PasskeyCredential) -> PortFuture<'_, Creation> {
                self.credentials.lock().unwrap().push(cred);
                Box::pin(async { Ok(Creation::Created) })
            }
            fn find_passkey(
                &self,
                id: PasskeyCredentialId,
            ) -> PortFuture<'_, Option<PasskeyCredential>> {
                let found = self
                    .credentials
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|c| c.credential_id() == &id)
                    .cloned();
                Box::pin(async move { Ok(found) })
            }
            fn list_passkeys(&self, _p: PrincipalId) -> PortFuture<'_, Vec<PasskeyCredential>> {
                let all = self.credentials.lock().unwrap().clone();
                Box::pin(async move { Ok(all) })
            }
            fn update_passkey_sign_count(
                &self,
                _id: PasskeyCredentialId,
                _s: u32,
                _u: Timestamp,
            ) -> PortFuture<'_, SignCountOutcome> {
                Box::pin(async { Ok(SignCountOutcome::Updated) })
            }
            fn delete_passkey(
                &self,
                _p: PrincipalId,
                _id: PasskeyCredentialId,
            ) -> PortFuture<'_, Deletion> {
                Box::pin(async { Ok(Deletion::Unknown) })
            }
        }

        struct StepUpLimiter;
        impl AttemptLimiter for StepUpLimiter {
            fn attempt(&self, _n: PrincipalName, _now: Timestamp) -> PortFuture<'_, Attempts> {
                Box::pin(async { Ok(Attempts::Permitted) })
            }
            fn clear(&self, _n: PrincipalName) -> PortFuture<'_, ()> {
                Box::pin(async { Ok(()) })
            }
        }

        let now = Timestamp::from_millis(1_700_000_000_000);
        let policy = default_policy();
        let rp = sample_policy();
        let issuer = crate::issuer::Issuer::parse("https://issuer.example").unwrap();
        let sessions = FixtureSessions::new();
        let principal = Principal::new(
            PrincipalId::parse("demo").unwrap(),
            PrincipalName::parse("demo").unwrap(),
        );
        let directory = StepUpDirectory {
            principal: principal.clone(),
            credentials: Mutex::new(Vec::new()),
        };
        let limiter = StepUpLimiter;
        let source = SequenceSource::default();

        let signing_key = carozo_crypto::Es256SigningKey::from_scalar([0x31_u8; 32]).unwrap();
        let (x, y) = signing_key.public_key().coordinates();
        let cred_id = PasskeyCredentialId::from_bytes(vec![0xAA; 16]).unwrap();
        let credential = PasskeyCredential::new(
            cred_id.clone(),
            principal.id().clone(),
            PasskeyPublicKey::es256(x, y).unwrap(),
            0,
            now,
            None,
            "Test Key",
        )
        .unwrap();
        assert_eq!(
            block_on(directory.register_passkey(credential)).unwrap(),
            Creation::Created
        );

        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let step_up_req = ParkedRequest::new(
            crate::client::ClientIdentifier::parse_protocol("sample-app").unwrap(),
            crate::authorization_details::GrantedPermissions::from_scope(
                Scope::parse("openid").unwrap(),
            )
            .unwrap(),
            Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM").unwrap(),
            redirects.matches("https://client.example/cb").unwrap(),
            None,
        )
        .with_required_acr(Some(Acr::Level2));

        let caps = WebAuthnAuthCaps {
            now,
            issuer: &issuer,
            policy: &policy,
            webauthn: &rp,
            sessions: &sessions,
            challenges: &sessions,
            passkeys: &directory,
            principals: &directory,
            attempts: &limiter,
            entropy: Entropy::new(&source),
        };

        // 1. UV=false assertion (passkey_presence_only -> Acr::Level1) against Acr::Level2 redirects.
        let handle1 = ParkedHandle::from_bytes([0x61_u8; 16]);
        assert_eq!(
            block_on(sessions.park(
                handle1.clone(),
                step_up_req.clone(),
                now,
                Timestamp::from_millis(now.as_millis() + 300_000),
            ))
            .unwrap(),
            Creation::Created
        );
        let Some(WebAuthnAuthBeginOutcome::Options(opts1)) =
            block_on(begin_authentication(&caps, handle1))
                .unwrap()
                .outcome
                .granted()
        else {
            panic!("expected options");
        };
        let (auth_data_no_uv, client_data_1, sig_1) =
            sign_test_assertion(&signing_key, &rp, opts1.challenge(), FLAG_UP, 1);
        let res1 = block_on(finish_authentication(
            &caps,
            WebAuthnAuthFinishInput {
                challenge_id: opts1.challenge_id().clone(),
                credential_id: cred_id.clone(),
                authenticator_data: auth_data_no_uv,
                client_data_json: client_data_1,
                signature: sig_1,
            },
        ))
        .unwrap();
        let redirect = res1
            .outcome
            .granted()
            .and_then(WebAuthnAuthFinishOutcome::redirected)
            .expect("UV=false on acr:2 must redirect");
        assert_eq!(
            redirect.error().code(),
            ErrorCode::UnmetAuthenticationRequirements
        );
        assert!(res1.audit.events().contains(&AuditEvent::step_up_unmet(
            &crate::client::ClientIdentifier::parse_protocol("sample-app").unwrap(),
            Acr::Level2
        )));

        // 2. UV=true assertion (passkey_user_verified -> Acr::Level2) succeeds.
        let handle2 = ParkedHandle::from_bytes([0x62_u8; 16]);
        assert_eq!(
            block_on(sessions.park(
                handle2.clone(),
                step_up_req,
                now,
                Timestamp::from_millis(now.as_millis() + 300_000),
            ))
            .unwrap(),
            Creation::Created
        );
        let Some(WebAuthnAuthBeginOutcome::Options(opts2)) =
            block_on(begin_authentication(&caps, handle2))
                .unwrap()
                .outcome
                .granted()
        else {
            panic!("expected options");
        };
        let (auth_data_uv, client_data_2, sig_2) =
            sign_test_assertion(&signing_key, &rp, opts2.challenge(), FLAG_UP | FLAG_UV, 2);
        let res2 = block_on(finish_authentication(
            &caps,
            WebAuthnAuthFinishInput {
                challenge_id: opts2.challenge_id().clone(),
                credential_id: cred_id,
                authenticator_data: auth_data_uv,
                client_data_json: client_data_2,
                signature: sig_2,
            },
        ))
        .unwrap();
        assert!(matches!(
            res2.outcome.granted(),
            Some(WebAuthnAuthFinishOutcome::Consent(_))
        ));
    }

    #[test]
    fn registration_requires_level2_step_up_when_passkey_already_exists() {
        use std::sync::Mutex;

        use crate::entropy::Entropy;
        use crate::port::{Deletion, PasskeyStore, PortFuture, PrincipalLookup};
        use crate::principal::{Principal, PrincipalName};
        use crate::session::Session;
        use crate::test_support::{FixtureSessions, SequenceSource, block_on, default_policy};

        struct EnrollStore {
            principal: Principal,
            passkeys: Mutex<Vec<PasskeyCredential>>,
        }
        impl PrincipalLookup for EnrollStore {
            fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
                let found = (self.principal.name() == &name).then(|| self.principal.clone());
                Box::pin(async move { Ok(found) })
            }
            fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
                let found = (self.principal.id() == &id).then(|| self.principal.clone());
                Box::pin(async move { Ok(found) })
            }
        }
        impl PasskeyStore for EnrollStore {
            fn register_passkey(&self, cred: PasskeyCredential) -> PortFuture<'_, Creation> {
                let mut guard = self.passkeys.lock().expect("lock");
                if guard
                    .iter()
                    .any(|existing| existing.credential_id == cred.credential_id)
                {
                    return Box::pin(async { Ok(Creation::Duplicate) });
                }
                guard.push(cred);
                Box::pin(async { Ok(Creation::Created) })
            }
            fn find_passkey(
                &self,
                id: PasskeyCredentialId,
            ) -> PortFuture<'_, Option<PasskeyCredential>> {
                let found = self
                    .passkeys
                    .lock()
                    .expect("lock")
                    .iter()
                    .find(|c| c.credential_id == id)
                    .cloned();
                Box::pin(async move { Ok(found) })
            }
            fn list_passkeys(
                &self,
                principal: PrincipalId,
            ) -> PortFuture<'_, Vec<PasskeyCredential>> {
                let list = self
                    .passkeys
                    .lock()
                    .expect("lock")
                    .iter()
                    .filter(|c| c.principal_id() == &principal)
                    .cloned()
                    .collect();
                Box::pin(async move { Ok(list) })
            }
            fn update_passkey_sign_count(
                &self,
                _id: PasskeyCredentialId,
                _count: u32,
                _now: Timestamp,
            ) -> PortFuture<'_, SignCountOutcome> {
                Box::pin(async { Ok(SignCountOutcome::Updated) })
            }
            fn delete_passkey(
                &self,
                _principal: PrincipalId,
                _id: PasskeyCredentialId,
            ) -> PortFuture<'_, Deletion> {
                Box::pin(async { Ok(Deletion::Deleted) })
            }
        }

        let now = Timestamp::from_millis(1_700_000_000_000);
        let policy = default_policy();
        let rp = sample_policy();
        let principal = Principal::new(
            PrincipalId::parse("passkey-stepup").unwrap(),
            PrincipalName::parse("passkey-stepup").unwrap(),
        );
        let store = EnrollStore {
            principal: principal.clone(),
            passkeys: Mutex::new(Vec::new()),
        };
        let sessions = FixtureSessions::new();
        let level1_session = SessionHash::from_bytes([0x11; 32]);
        let level2_session = SessionHash::from_bytes([0x22; 32]);
        sessions.insert_session(Session::new(
            level1_session,
            principal.id().clone(),
            now,
            Timestamp::from_millis(now.as_millis() + 600_000),
        ));
        sessions.insert_session(
            Session::new(
                level2_session,
                principal.id().clone(),
                now,
                Timestamp::from_millis(now.as_millis() + 600_000),
            )
            .with_auth_strength(AuthStrength::passkey_user_verified()),
        );
        let source = SequenceSource::default();
        let caps = WebAuthnEnrollCaps {
            now,
            policy: &policy,
            webauthn: &rp,
            principals: &store,
            passkeys: &store,
            sessions: &sessions,
            challenges: &sessions,
            entropy: Entropy::new(&source),
        };

        // 1. First passkey enrolls cleanly from a Level-1 password session.
        let Some(WebAuthnRegBeginOutcome::Options(first_opts)) =
            block_on(begin_registration(&caps, level1_session))
                .unwrap()
                .outcome
                .granted()
        else {
            panic!("first registration options expected");
        };
        let sk1 = carozo_crypto::Es256SigningKey::from_scalar([0x41; 32]).unwrap();
        let (x1, y1) = sk1.public_key().coordinates();
        let pk1 = PasskeyPublicKey::es256(x1, y1).unwrap();
        let att1 = build_registration_attestation(
            rp.rp_id(),
            FLAG_UP | FLAG_UV | FLAG_AT,
            0,
            b"cred-first",
            &pk1,
            None,
        );
        let cd1 = format!(
            r#"{{"type":"webauthn.create","challenge":"{}","origin":"{}"}}"#,
            first_opts.challenge().encode(),
            rp.allowed_origins()[0]
        )
        .into_bytes();
        let finish1 = block_on(finish_registration(
            &caps,
            level1_session,
            WebAuthnRegFinishInput {
                challenge_id: first_opts.challenge_id().clone(),
                attestation_object: att1,
                client_data_json: cd1,
                label: String::from("Primary"),
            },
        ))
        .unwrap();
        assert!(matches!(
            finish1.outcome.granted(),
            Some(WebAuthnRegFinishOutcome::Enrolled { .. })
        ));

        // 2. Adding a second passkey from a Level-1 session fails closed at begin.
        let level1_second = block_on(begin_registration(&caps, level1_session)).unwrap();
        assert_eq!(
            level1_second.outcome.granted(),
            Some(WebAuthnRegBeginOutcome::Unauthenticated)
        );
        assert_eq!(level1_second.audit.events()[0].kind(), "passkey_refused");

        // 3. Starting second passkey registration with Level-2 succeeds.
        let Some(WebAuthnRegBeginOutcome::Options(second_opts)) =
            block_on(begin_registration(&caps, level2_session))
                .unwrap()
                .outcome
                .granted()
        else {
            panic!("level-2 registration options expected");
        };
        let sk2 = carozo_crypto::Es256SigningKey::from_scalar([0x42; 32]).unwrap();
        let (x2, y2) = sk2.public_key().coordinates();
        let pk2 = PasskeyPublicKey::es256(x2, y2).unwrap();
        let att2 = build_registration_attestation(
            rp.rp_id(),
            FLAG_UP | FLAG_UV | FLAG_AT,
            0,
            b"cred-second",
            &pk2,
            None,
        );
        let cd2 = format!(
            r#"{{"type":"webauthn.create","challenge":"{}","origin":"{}"}}"#,
            second_opts.challenge().encode(),
            rp.allowed_origins()[0]
        )
        .into_bytes();

        // 4. Attempting to finish with the Level-1 session fails without consuming the challenge.
        let downgrade_finish = block_on(finish_registration(
            &caps,
            level1_session,
            WebAuthnRegFinishInput {
                challenge_id: second_opts.challenge_id().clone(),
                attestation_object: att2.clone(),
                client_data_json: cd2.clone(),
                label: String::from("Backup"),
            },
        ))
        .unwrap();
        assert_eq!(
            downgrade_finish.outcome.granted(),
            Some(WebAuthnRegFinishOutcome::Unauthenticated)
        );
        assert_eq!(downgrade_finish.audit.events()[0].kind(), "passkey_refused");

        // 5. Finishing with the Level-2 session commits the second passkey.
        let finish2 = block_on(finish_registration(
            &caps,
            level2_session,
            WebAuthnRegFinishInput {
                challenge_id: second_opts.challenge_id().clone(),
                attestation_object: att2,
                client_data_json: cd2,
                label: String::from("Backup"),
            },
        ))
        .unwrap();
        assert!(matches!(
            finish2.outcome.granted(),
            Some(WebAuthnRegFinishOutcome::Enrolled { .. })
        ));
        assert_eq!(store.passkeys.lock().expect("lock").len(), 2);
    }

    #[test]
    fn finish_authentication_clears_attempts_best_effort_on_found_and_insufficient_acr() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        use crate::authorization_details::GrantedPermissions;
        use crate::client::ClientType;
        use crate::entropy::Entropy;
        use crate::issuer::Issuer;
        use crate::port::{
            AttemptLimiter, Attempts, Deletion, PasskeyStore, PortFuture, PrincipalLookup, Sessions,
        };
        use crate::principal::{Principal, PrincipalName};
        use crate::redirect::RegisteredRedirects;
        use crate::scope::Scope;
        use crate::session::{Challenge, ParkedHandle, ParkedRequest};
        use crate::test_support::{FixtureSessions, SequenceSource, block_on, default_policy};

        struct FailingClearAttempts {
            clears: AtomicUsize,
        }
        impl AttemptLimiter for FailingClearAttempts {
            fn attempt(&self, _n: PrincipalName, _now: Timestamp) -> PortFuture<'_, Attempts> {
                Box::pin(async { Ok(Attempts::Permitted) })
            }
            fn clear(&self, _n: PrincipalName) -> PortFuture<'_, ()> {
                self.clears.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Err(crate::fault::Unavailable::new("attempt_limiter")) })
            }
        }

        struct SinglePasskeyStore {
            principal: Principal,
            credential: PasskeyCredential,
        }
        impl PrincipalLookup for SinglePasskeyStore {
            fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
                let found = (self.principal.name() == &name).then(|| self.principal.clone());
                Box::pin(async move { Ok(found) })
            }
            fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
                let found = (self.principal.id() == &id).then(|| self.principal.clone());
                Box::pin(async move { Ok(found) })
            }
        }
        impl PasskeyStore for SinglePasskeyStore {
            fn register_passkey(&self, _c: PasskeyCredential) -> PortFuture<'_, Creation> {
                Box::pin(async { Ok(Creation::Created) })
            }
            fn find_passkey(
                &self,
                id: PasskeyCredentialId,
            ) -> PortFuture<'_, Option<PasskeyCredential>> {
                let found = (self.credential.credential_id == id).then(|| self.credential.clone());
                Box::pin(async move { Ok(found) })
            }
            fn list_passkeys(&self, _p: PrincipalId) -> PortFuture<'_, Vec<PasskeyCredential>> {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn update_passkey_sign_count(
                &self,
                _id: PasskeyCredentialId,
                _count: u32,
                _now: Timestamp,
            ) -> PortFuture<'_, SignCountOutcome> {
                Box::pin(async { Ok(SignCountOutcome::Updated) })
            }
            fn delete_passkey(
                &self,
                _p: PrincipalId,
                _id: PasskeyCredentialId,
            ) -> PortFuture<'_, Deletion> {
                Box::pin(async { Ok(Deletion::Deleted) })
            }
        }

        let now = Timestamp::from_millis(1_700_000_000_000);
        let policy = default_policy();
        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let rp = sample_policy();
        let signing_key = carozo_crypto::Es256SigningKey::from_scalar([0x43; 32]).unwrap();
        let (x, y) = signing_key.public_key().coordinates();
        let cred_id = PasskeyCredentialId::from_bytes(b"cred-best-effort".to_vec()).unwrap();
        let principal = Principal::new(
            PrincipalId::parse("alice-best-effort").unwrap(),
            PrincipalName::parse("alice-best-effort").unwrap(),
        );
        let credential = PasskeyCredential::new(
            cred_id.clone(),
            principal.id().clone(),
            PasskeyPublicKey::es256(x, y).unwrap(),
            0,
            now,
            None,
            "Key",
        )
        .unwrap();
        let store = SinglePasskeyStore {
            principal,
            credential,
        };
        let attempts = FailingClearAttempts {
            clears: AtomicUsize::new(0),
        };
        let sessions = FixtureSessions::new();
        let source = SequenceSource::default();
        let caps = WebAuthnAuthCaps {
            now,
            policy: &policy,
            issuer: &issuer,
            webauthn: &rp,
            principals: &store,
            passkeys: &store,
            sessions: &sessions,
            challenges: &sessions,
            attempts: &attempts,
            entropy: Entropy::new(&source),
        };

        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let step_up_req = ParkedRequest::new(
            crate::client::ClientIdentifier::parse_protocol("sample-app").unwrap(),
            GrantedPermissions::from_scope(Scope::parse("openid").unwrap()).unwrap(),
            Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM").unwrap(),
            redirects.matches("https://client.example/cb").unwrap(),
            None,
        )
        .with_required_acr(Some(Acr::Level2));

        // 1. InsufficientAcr clears attempts best-effort and still redirects cleanly.
        let handle1 = ParkedHandle::from_bytes([0x71; 16]);
        block_on(sessions.park(
            handle1.clone(),
            step_up_req.clone(),
            now,
            Timestamp::from_millis(now.as_millis() + 300_000),
        ))
        .unwrap();
        let Some(WebAuthnAuthBeginOutcome::Options(opts1)) =
            block_on(begin_authentication(&caps, handle1))
                .unwrap()
                .outcome
                .granted()
        else {
            panic!("options expected");
        };
        let (ad1, cd1, sig1) =
            sign_test_assertion(&signing_key, &rp, opts1.challenge(), FLAG_UP, 1);
        let res1 = block_on(finish_authentication(
            &caps,
            WebAuthnAuthFinishInput {
                challenge_id: opts1.challenge_id().clone(),
                credential_id: cred_id.clone(),
                authenticator_data: ad1,
                client_data_json: cd1,
                signature: sig1,
            },
        ))
        .expect("best-effort clear outage must not fault InsufficientAcr");
        assert!(res1.outcome.granted().unwrap().is_redirected());
        assert_eq!(attempts.clears.load(Ordering::SeqCst), 1);

        // 2. Found clears attempts best-effort and still returns Consent on limiter outage.
        let handle2 = ParkedHandle::from_bytes([0x72; 16]);
        block_on(sessions.park(
            handle2.clone(),
            step_up_req,
            now,
            Timestamp::from_millis(now.as_millis() + 300_000),
        ))
        .unwrap();
        let Some(WebAuthnAuthBeginOutcome::Options(opts2)) =
            block_on(begin_authentication(&caps, handle2))
                .unwrap()
                .outcome
                .granted()
        else {
            panic!("options expected");
        };
        let (ad2, cd2, sig2) =
            sign_test_assertion(&signing_key, &rp, opts2.challenge(), FLAG_UP | FLAG_UV, 2);
        let res2 = block_on(finish_authentication(
            &caps,
            WebAuthnAuthFinishInput {
                challenge_id: opts2.challenge_id().clone(),
                credential_id: cred_id,
                authenticator_data: ad2,
                client_data_json: cd2,
                signature: sig2,
            },
        ))
        .expect("best-effort clear outage must not fault committed Found admission");
        assert!(matches!(
            res2.outcome.granted(),
            Some(WebAuthnAuthFinishOutcome::Consent(_))
        ));
        assert_eq!(attempts.clears.load(Ordering::SeqCst), 2);
    }

    fn sign_test_assertion(
        key: &carozo_crypto::Es256SigningKey,
        rp: &WebAuthnPolicy,
        challenge: &WebAuthnChallenge,
        flags: u8,
        sign_count: u32,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut auth_data = Vec::with_capacity(MIN_AUTH_DATA_LEN);
        auth_data.extend_from_slice(&rp.rp_id_hash());
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        let client_data = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}"}}"#,
            challenge.encode(),
            rp.allowed_origins()[0]
        )
        .into_bytes();
        let hash = carozo_crypto::sha256(&client_data);
        let mut msg = Vec::with_capacity(auth_data.len() + 32);
        msg.extend_from_slice(&auth_data);
        msg.extend_from_slice(&hash);
        let raw_sig = key.sign(&msg);
        let der_sig = raw_p256_sig_to_der(&raw_sig);
        (auth_data, client_data, der_sig)
    }

    fn raw_p256_sig_to_der(raw: &[u8; 64]) -> Vec<u8> {
        fn der_int(bytes: &[u8]) -> Vec<u8> {
            let trimmed = bytes
                .iter()
                .position(|&b| b != 0)
                .map_or(&bytes[bytes.len() - 1..], |idx| &bytes[idx..]);
            let mut out = Vec::new();
            out.push(0x02);
            if trimmed[0] & 0x80 != 0 {
                out.push(u8::try_from(trimmed.len() + 1).unwrap());
                out.push(0x00);
            } else {
                out.push(u8::try_from(trimmed.len()).unwrap());
            }
            out.extend_from_slice(trimmed);
            out
        }
        let r = der_int(&raw[..32]);
        let s = der_int(&raw[32..]);
        let mut seq = Vec::new();
        seq.push(0x30);
        seq.push(u8::try_from(r.len() + s.len()).unwrap());
        seq.extend_from_slice(&r);
        seq.extend_from_slice(&s);
        seq
    }
}
