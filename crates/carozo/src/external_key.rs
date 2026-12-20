//! Verify-only external public key algebra and JWK Set parsing for federated
//! identity providers.
//!
//! First-party token issuance remains strictly confined to [`crate::Algorithm`]
//! (`ES256`, `ES384`, `Ed25519`, and `ML-DSA`). This module defines an isolated
//! verify-only key algebra that adds external `RS256` and `PS256` verification
//! without introducing RSA into the first-party signing or discovery surface.

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::key::{Algorithm, JwkError, KeyId, PRIVATE_JWK_MEMBERS, PublicKeyMaterial};
use crate::time::{Timestamp, from_numeric_date, to_numeric_date};

/// Maximum accepted byte length of one serialized external JWK Set document.
pub const MAX_EXTERNAL_JWKS_BYTES: usize = 65_536;

/// Maximum number of validated signing keys retained in one [`ExternalKeySet`].
pub const MAX_EXTERNAL_JWKS_KEYS: usize = 32;

/// Maximum number of raw entries inspected in one external JWK Set `keys`
/// array before rejecting the document.
pub const MAX_EXTERNAL_JWKS_RAW_ENTRIES: usize = 64;

/// Maximum accepted base64url character length of an RSA modulus (`n`) up to
/// 4096 bits (512 bytes encodes to 683 unpadded base64url characters).
const MAX_RSA_MODULUS_B64_LEN: usize = 683;

/// Maximum accepted base64url character length of an RSA exponent (`e`) up to
/// 8 bytes (8 bytes encodes to 11 unpadded base64url characters).
const MAX_RSA_EXPONENT_B64_LEN: usize = 11;

/// Maximum number of elements inspected in one JWK `key_ops` array.
const MAX_KEY_OPS_LEN: usize = 16;

/// Signature algorithm accepted when verifying tokens issued by external
/// identity providers.
///
/// # Security Invariant
///
/// This enum is closed over asymmetric verification algorithms and carries no
/// `none` or symmetric `HS*` variant. This type is distinct from
/// [`crate::Algorithm`], so `RS256` and `PS256` cannot enter first-party
/// signing, key generation, or discovery metadata.
///
/// ```compile_fail,E0308
/// # use carozo::{Algorithm, ExternalAlgorithm};
/// // External verification algorithms cannot stand where a first-party
/// // issuance algorithm is required.
/// let _first_party: Algorithm = ExternalAlgorithm::Rs256;
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExternalAlgorithm {
    /// ECDSA over P-256 with SHA-256 (`ES256`, RFC 7518 section 3.4).
    Es256,
    /// ECDSA over P-384 with SHA-384 (`ES384`, RFC 7518 section 3.4).
    Es384,
    /// Ed25519 signatures (`Ed25519`, RFC 9864; also verifies legacy `EdDSA`).
    Ed25519,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (`RS256`, RFC 7518 section 3.3).
    Rs256,
    /// RSASSA-PSS with SHA-256 and 32-byte salt (`PS256`, RFC 7518 section 3.5).
    Ps256,
    /// FIPS 204 `ML-DSA-44` signatures (RFC 9964).
    MlDsa44,
    /// FIPS 204 `ML-DSA-65` signatures (RFC 9964).
    MlDsa65,
    /// FIPS 204 `ML-DSA-87` signatures (RFC 9964).
    MlDsa87,
}

impl ExternalAlgorithm {
    /// Parses a JWS `alg` header identifier accepted for external token
    /// verification.
    ///
    /// Per RFC 9864, accepts both fully specified `Ed25519` and legacy `EdDSA`
    /// when verifying external signatures.
    ///
    /// # Security Invariant
    ///
    /// Rejects `none`, all symmetric `HS*` algorithms, unsupported RSA hash
    /// variants (`RS384`, `RS512`, `PS384`, and `PS512`), and every
    /// unrecognized string.
    #[must_use]
    pub fn parse_jws_alg(value: &str) -> Option<ExternalAlgorithm> {
        match value {
            "ES256" => Some(ExternalAlgorithm::Es256),
            "ES384" => Some(ExternalAlgorithm::Es384),
            "Ed25519" | "EdDSA" => Some(ExternalAlgorithm::Ed25519),
            "RS256" => Some(ExternalAlgorithm::Rs256),
            "PS256" => Some(ExternalAlgorithm::Ps256),
            "ML-DSA-44" => Some(ExternalAlgorithm::MlDsa44),
            "ML-DSA-65" => Some(ExternalAlgorithm::MlDsa65),
            "ML-DSA-87" => Some(ExternalAlgorithm::MlDsa87),
            _ => None,
        }
    }

    /// Returns the canonical registered JWS `alg` identifier for this
    /// algorithm.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            ExternalAlgorithm::Es256 => "ES256",
            ExternalAlgorithm::Es384 => "ES384",
            ExternalAlgorithm::Ed25519 => "Ed25519",
            ExternalAlgorithm::Rs256 => "RS256",
            ExternalAlgorithm::Ps256 => "PS256",
            ExternalAlgorithm::MlDsa44 => "ML-DSA-44",
            ExternalAlgorithm::MlDsa65 => "ML-DSA-65",
            ExternalAlgorithm::MlDsa87 => "ML-DSA-87",
        }
    }
}

impl fmt::Display for ExternalAlgorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl From<Algorithm> for ExternalAlgorithm {
    fn from(algorithm: Algorithm) -> ExternalAlgorithm {
        match algorithm {
            Algorithm::Es256 => ExternalAlgorithm::Es256,
            Algorithm::Es384 => ExternalAlgorithm::Es384,
            Algorithm::Ed25519 => ExternalAlgorithm::Ed25519,
            Algorithm::MlDsa44 => ExternalAlgorithm::MlDsa44,
            Algorithm::MlDsa65 => ExternalAlgorithm::MlDsa65,
            Algorithm::MlDsa87 => ExternalAlgorithm::MlDsa87,
        }
    }
}

/// Validated public key material held by an [`ExternalPublicKey`].
///
/// # Security Invariant
///
/// Both variants wrap types that validate cryptographic invariants at
/// construction time ([`PublicKeyMaterial`] and
/// [`carozo_crypto::RsaVerifyingKey`]). Neither variant holds private key bytes
/// or signing capability.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub enum ExternalKeyMaterial {
    /// Validated native asymmetric public key material (`ES256`, `ES384`,
    /// `Ed25519`, or `ML-DSA`).
    Native(PublicKeyMaterial),
    /// Validated verify-only RSA public key material (`RS256` or `PS256`).
    Rsa(carozo_crypto::RsaVerifyingKey),
}

impl ExternalKeyMaterial {
    /// Reports whether this public key material can verify signatures produced
    /// under `algorithm`.
    #[must_use]
    pub const fn supports_algorithm(&self, algorithm: ExternalAlgorithm) -> bool {
        match self {
            ExternalKeyMaterial::Rsa(_) => {
                matches!(
                    algorithm,
                    ExternalAlgorithm::Rs256 | ExternalAlgorithm::Ps256
                )
            }
            ExternalKeyMaterial::Native(material) => match material.algorithm() {
                Algorithm::Es256 => matches!(algorithm, ExternalAlgorithm::Es256),
                Algorithm::Es384 => matches!(algorithm, ExternalAlgorithm::Es384),
                Algorithm::Ed25519 => matches!(algorithm, ExternalAlgorithm::Ed25519),
                Algorithm::MlDsa44 => matches!(algorithm, ExternalAlgorithm::MlDsa44),
                Algorithm::MlDsa65 => matches!(algorithm, ExternalAlgorithm::MlDsa65),
                Algorithm::MlDsa87 => matches!(algorithm, ExternalAlgorithm::MlDsa87),
            },
        }
    }
}

/// Reason that an untrusted external JWK, external JWK Set, or external public
/// key construction was refused.
///
/// # Security Invariant
///
/// Every variant is a unit variant that carries zero input bytes, so parsing
/// errors cannot leak untrusted JWK text or key parameters into logs or
/// responses.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ExternalKeyError {
    /// The JSON document is empty, exceeds [`MAX_EXTERNAL_JWKS_BYTES`], carries
    /// duplicate JSON object keys, or does not match the `{"keys":[...]}`
    /// structure.
    #[error("the external JWK Set document is malformed")]
    Malformed,
    /// A JWK entry carries a forbidden private member or symmetric key type.
    #[error("the external JWK contains a forbidden private or symmetric key member")]
    PrivateMemberPresent,
    /// A JWK entry names a forbidden algorithm such as `none` or `HS*`.
    #[error("the external JWK names a forbidden algorithm")]
    ForbiddenAlgorithm,
    /// A signing JWK entry carries an unsupported `kty`.
    #[error("the external JWK key type is unsupported")]
    UnsupportedKeyType,
    /// A signing JWK entry carries an unsupported `crv`.
    #[error("the external JWK curve is unsupported")]
    UnsupportedCurve,
    /// A signing JWK entry carries an unsupported `alg`.
    #[error("the external JWK algorithm is unsupported")]
    UnsupportedAlgorithm,
    /// An explicit key algorithm disagrees with the public key material.
    #[error("the external key algorithm disagrees with the key material")]
    AlgorithmMismatch,
    /// A signing JWK entry carries an invalid `key_ops` list.
    #[error("the external JWK key operations are invalid for signature verification")]
    UnsupportedKeyOps,
    /// A JWK entry carries an invalid `kid`.
    #[error("the external JWK key identifier is invalid")]
    InvalidKeyId,
    /// A signing JWK entry carries invalid or weak public key material.
    #[error("the external JWK public key material is invalid")]
    InvalidKeyMaterial,
    /// A key specifies a validity window where `valid_from >= valid_until`.
    #[error("the external key validity window is invalid")]
    InvalidValidityWindow,
    /// Zero valid signing keys remain in the external JWK Set.
    #[error("the external JWK Set contains no valid signing keys")]
    EmptyKeySet,
    /// The raw `keys` array exceeds [`MAX_EXTERNAL_JWKS_RAW_ENTRIES`].
    #[error("the external JWK Set exceeds the maximum raw entry limit")]
    TooManyEntries,
    /// The external JWK Set exceeds [`MAX_EXTERNAL_JWKS_KEYS`] signing keys.
    #[error("the external JWK Set exceeds the maximum signing key limit")]
    TooManyKeys,
    /// Two signing keys in the external JWK Set share the same `kid`.
    #[error("the external JWK Set contains duplicate key identifiers")]
    DuplicateKeyId,
}

/// One validated verify-only public key published by an external identity
/// provider.
///
/// # Security Invariant
///
/// Construction enforces `valid_from < valid_until` when both bounds are
/// present and enforces algorithm compatibility when an explicit `algorithm`
/// pin is supplied. Verification checks algorithm compatibility before
/// invoking `carozo-crypto`, preventing algorithm confusion attacks.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct ExternalPublicKey {
    key_id: Option<KeyId>,
    algorithm: Option<ExternalAlgorithm>,
    material: ExternalKeyMaterial,
    valid_from: Option<Timestamp>,
    valid_until: Option<Timestamp>,
}

impl ExternalPublicKey {
    /// Constructs a validated external public key.
    ///
    /// # Security Invariant
    ///
    /// Refuses inverted or zero-length validity windows (`valid_from >=
    /// valid_until`) and refuses any explicit `algorithm` that is incompatible
    /// with `material`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ExternalKeyError::InvalidValidityWindow`] when `valid_from >=
    /// valid_until`, or [`ExternalKeyError::AlgorithmMismatch`] when
    /// `algorithm` disagrees with `material`.
    pub fn new(
        key_id: Option<KeyId>,
        algorithm: Option<ExternalAlgorithm>,
        material: ExternalKeyMaterial,
        valid_from: Option<Timestamp>,
        valid_until: Option<Timestamp>,
    ) -> Result<ExternalPublicKey, ExternalKeyError> {
        if let (Some(nbf), Some(exp)) = (valid_from, valid_until)
            && nbf >= exp
        {
            return Err(ExternalKeyError::InvalidValidityWindow);
        }
        if let Some(alg) = algorithm
            && !material.supports_algorithm(alg)
        {
            return Err(ExternalKeyError::AlgorithmMismatch);
        }
        Ok(ExternalPublicKey {
            key_id,
            algorithm,
            material,
            valid_from,
            valid_until,
        })
    }

    /// Returns the optional key identifier (`kid`).
    #[must_use]
    pub fn key_id(&self) -> Option<&KeyId> {
        self.key_id.as_ref()
    }

    /// Returns the optional pinned verification algorithm (`alg`).
    #[must_use]
    pub const fn algorithm(&self) -> Option<ExternalAlgorithm> {
        self.algorithm
    }

    /// Returns the validated public key material.
    #[must_use]
    pub const fn material(&self) -> &ExternalKeyMaterial {
        &self.material
    }

    /// Returns the optional not-before instant (`nbf`).
    #[must_use]
    pub const fn valid_from(&self) -> Option<Timestamp> {
        self.valid_from
    }

    /// Returns the optional expiry instant (`exp`).
    #[must_use]
    pub const fn valid_until(&self) -> Option<Timestamp> {
        self.valid_until
    }

    /// Reports whether this key is within its validity window at `now`.
    ///
    /// # Security Invariant
    ///
    /// Enforces a half-open validity interval `[valid_from, valid_until)` using
    /// caller-supplied `now` with zero ambient clock access.
    #[must_use]
    pub const fn is_valid_at(&self, now: Timestamp) -> bool {
        let after_start = match self.valid_from {
            Some(nbf) => now.as_millis() >= nbf.as_millis(),
            None => true,
        };
        let before_end = match self.valid_until {
            Some(exp) => now.as_millis() < exp.as_millis(),
            None => true,
        };
        after_start && before_end
    }

    /// Reports whether this key permits signature verification under `alg`.
    ///
    /// # Security Invariant
    ///
    /// When the key pins an explicit `algorithm`, only that exact algorithm is
    /// accepted. Otherwise, RSA material permits `RS256` and `PS256` while
    /// native material permits only its exact curve or parameter-set algorithm.
    #[must_use]
    pub const fn supports_algorithm(&self, alg: ExternalAlgorithm) -> bool {
        match self.algorithm {
            Some(pinned) => matches!(
                (pinned, alg),
                (ExternalAlgorithm::Es256, ExternalAlgorithm::Es256)
                    | (ExternalAlgorithm::Es384, ExternalAlgorithm::Es384)
                    | (ExternalAlgorithm::Ed25519, ExternalAlgorithm::Ed25519)
                    | (ExternalAlgorithm::Rs256, ExternalAlgorithm::Rs256)
                    | (ExternalAlgorithm::Ps256, ExternalAlgorithm::Ps256)
                    | (ExternalAlgorithm::MlDsa44, ExternalAlgorithm::MlDsa44)
                    | (ExternalAlgorithm::MlDsa65, ExternalAlgorithm::MlDsa65)
                    | (ExternalAlgorithm::MlDsa87, ExternalAlgorithm::MlDsa87)
            ),
            None => self.material.supports_algorithm(alg),
        }
    }

    /// Verifies a raw JWS `signature` over `signing_input` using `alg`.
    ///
    /// # Security Invariant
    ///
    /// Checks [`ExternalPublicKey::supports_algorithm`] before calling
    /// `carozo-crypto` and returns `false` on any algorithm mismatch, length
    /// mismatch, or verification failure.
    #[must_use]
    pub fn verify(&self, alg: ExternalAlgorithm, signing_input: &[u8], signature: &[u8]) -> bool {
        if !self.supports_algorithm(alg) {
            return false;
        }
        match &self.material {
            ExternalKeyMaterial::Native(material) => {
                material.verify_jws_signature(signing_input, signature)
            }
            ExternalKeyMaterial::Rsa(rsa_key) => match alg {
                ExternalAlgorithm::Rs256 => rsa_key.verify_rs256(signing_input, signature),
                ExternalAlgorithm::Ps256 => rsa_key.verify_ps256(signing_input, signature),
                _ => false,
            },
        }
    }
}

/// Bounded set of validated verify-only external signing keys (`1..=32`).
///
/// # Security Invariant
///
/// Holds between one and [`MAX_EXTERNAL_JWKS_KEYS`] validated asymmetric
/// public keys with unique non-empty [`KeyId`] values and zero private or
/// symmetric key material. Key selection without a `kid` fails closed unless
/// exactly one key is valid at `now` and supports the requested algorithm.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct ExternalKeySet(Vec<ExternalPublicKey>);

impl ExternalKeySet {
    /// Builds a validated external key set from `keys`.
    ///
    /// # Security Invariant
    ///
    /// Enforces `1..=32` signing keys and rejects duplicate non-empty `kid`
    /// values so key lookup by `kid` is always unambiguous.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ExternalKeyError::EmptyKeySet`],
    /// [`ExternalKeyError::TooManyKeys`], or
    /// [`ExternalKeyError::DuplicateKeyId`] when invariants fail.
    pub fn new(keys: Vec<ExternalPublicKey>) -> Result<ExternalKeySet, ExternalKeyError> {
        if keys.is_empty() {
            return Err(ExternalKeyError::EmptyKeySet);
        }
        if keys.len() > MAX_EXTERNAL_JWKS_KEYS {
            return Err(ExternalKeyError::TooManyKeys);
        }
        for (index, key) in keys.iter().enumerate() {
            if let Some(kid) = key.key_id()
                && keys[..index]
                    .iter()
                    .any(|earlier| earlier.key_id() == Some(kid))
            {
                return Err(ExternalKeyError::DuplicateKeyId);
            }
        }
        Ok(ExternalKeySet(keys))
    }

    /// Parses and cryptographically validates an external JWK Set JSON
    /// document (`{"keys":[...]}`) up to [`MAX_EXTERNAL_JWKS_BYTES`].
    ///
    /// # Security Invariant
    ///
    /// Enforces the 64 KiB byte ceiling, rejects duplicate JSON object keys at
    /// every depth, caps raw entries at [`MAX_EXTERNAL_JWKS_RAW_ENTRIES`],
    /// unconditionally rejects private JWK members, `kty == "oct"`, `alg ==
    /// "none"`, and `alg` starting with `"HS"` across every entry, cleanly
    /// skips non-signing entries (`"use": "enc"` or `key_ops` excluding
    /// `"verify"`), validates `nbf < exp` when present, enforces unique
    /// non-empty `kid` values, and requires between 1 and 32 valid signing
    /// keys.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ExternalKeyError`] when any structural, security, key
    /// material, validity window, count, or uniqueness rule fails.
    pub fn parse_jwks_json(json: &str) -> Result<ExternalKeySet, ExternalKeyError> {
        if json.is_empty() || json.len() > MAX_EXTERNAL_JWKS_BYTES {
            return Err(ExternalKeyError::Malformed);
        }
        let root = crate::json_strict::parse_unique_json_object(json.as_bytes())
            .ok_or(ExternalKeyError::Malformed)?;
        let entries = root
            .get("keys")
            .and_then(Value::as_array)
            .ok_or(ExternalKeyError::Malformed)?;
        if entries.is_empty() {
            return Err(ExternalKeyError::EmptyKeySet);
        }
        if entries.len() > MAX_EXTERNAL_JWKS_RAW_ENTRIES {
            return Err(ExternalKeyError::TooManyEntries);
        }

        let mut parsed_keys: Vec<ExternalPublicKey> = Vec::new();
        for entry in entries {
            let obj = entry.as_object().ok_or(ExternalKeyError::Malformed)?;
            reject_forbidden_jwk_members(obj)?;

            if is_non_signing_jwk(obj)? {
                continue;
            }

            let parsed = parse_signing_jwk(obj)?;
            if let Some(kid) = parsed.key_id()
                && parsed_keys
                    .iter()
                    .any(|earlier| earlier.key_id() == Some(kid))
            {
                return Err(ExternalKeyError::DuplicateKeyId);
            }
            if parsed_keys.len() >= MAX_EXTERNAL_JWKS_KEYS {
                return Err(ExternalKeyError::TooManyKeys);
            }
            parsed_keys.push(parsed);
        }

        if parsed_keys.is_empty() {
            return Err(ExternalKeyError::EmptyKeySet);
        }
        Ok(ExternalKeySet(parsed_keys))
    }

    /// Returns the validated signing keys in document order.
    #[must_use]
    pub fn keys(&self) -> &[ExternalPublicKey] {
        &self.0
    }

    /// Serializes this validated public verification key set as a canonical
    /// JWK Set JSON document (`{"keys":[...]}`).
    ///
    /// # Security Invariant
    ///
    /// Emits public verification parameters only (`n`, `e`, `x`, `y`, `pub`,
    /// `use`, optional `alg`, optional `kid`, optional `nbf`, and optional
    /// `exp`) and never emits private or symmetric key members. Every output
    /// document parses back cleanly through [`ExternalKeySet::parse_jwks_json`].
    #[must_use]
    pub fn to_jwks_json(&self) -> String {
        let keys: Vec<Value> = self.0.iter().map(serialize_external_jwk).collect();
        let mut root = Map::new();
        root.insert(String::from("keys"), Value::Array(keys));
        Value::Object(root).to_string()
    }

    /// Selects a verification key matching optional `key_id`, `algorithm`, and
    /// validity instant `now`.
    ///
    /// # Security Invariant
    ///
    /// When `key_id` is `Some`, selects the exact matching key only if that
    /// key is valid at `now` and supports `algorithm`. When `key_id` is
    /// `None`, succeeds only when exactly one key in the set is valid at `now`
    /// and supports `algorithm`, failing closed on ambiguity.
    #[must_use]
    pub fn select(
        &self,
        key_id: Option<&KeyId>,
        algorithm: ExternalAlgorithm,
        now: Timestamp,
    ) -> Option<&ExternalPublicKey> {
        match key_id {
            Some(kid) => self.0.iter().find(|entry| {
                entry.key_id() == Some(kid)
                    && entry.is_valid_at(now)
                    && entry.supports_algorithm(algorithm)
            }),
            None => {
                let mut matches = self
                    .0
                    .iter()
                    .filter(|entry| entry.is_valid_at(now) && entry.supports_algorithm(algorithm));
                let first = matches.next()?;
                if matches.next().is_some() {
                    return None;
                }
                Some(first)
            }
        }
    }
}

/// Serializes one validated [`ExternalPublicKey`] as a public JSON Web Key
/// object.
fn serialize_external_jwk(key: &ExternalPublicKey) -> Value {
    let mut obj = Map::new();
    match key.material() {
        ExternalKeyMaterial::Rsa(rsa_key) => {
            obj.insert(String::from("kty"), Value::String(String::from("RSA")));
            obj.insert(
                String::from("n"),
                Value::String(URL_SAFE_NO_PAD.encode(rsa_key.modulus_be())),
            );
            obj.insert(
                String::from("e"),
                Value::String(URL_SAFE_NO_PAD.encode(rsa_key.exponent_be())),
            );
            if let Some(alg) = key.algorithm() {
                obj.insert(String::from("alg"), Value::String(alg.as_str().to_owned()));
            }
        }
        ExternalKeyMaterial::Native(native) => {
            let alg = native.algorithm();
            obj.insert(
                String::from("kty"),
                Value::String(alg.key_type().to_owned()),
            );
            if let Some(curve) = alg.curve() {
                obj.insert(String::from("crv"), Value::String(curve.to_owned()));
            }
            if let Some((x, y)) = native.p256_coordinates() {
                obj.insert(String::from("x"), Value::String(URL_SAFE_NO_PAD.encode(x)));
                obj.insert(String::from("y"), Value::String(URL_SAFE_NO_PAD.encode(y)));
            } else if let Some((x, y)) = native.p384_coordinates() {
                obj.insert(String::from("x"), Value::String(URL_SAFE_NO_PAD.encode(x)));
                obj.insert(String::from("y"), Value::String(URL_SAFE_NO_PAD.encode(y)));
            } else if let Some(ed) = native.as_bytes() {
                obj.insert(String::from("x"), Value::String(URL_SAFE_NO_PAD.encode(ed)));
            } else if let Some(pub_bytes) = native.ml_dsa_bytes() {
                obj.insert(
                    String::from("pub"),
                    Value::String(URL_SAFE_NO_PAD.encode(pub_bytes)),
                );
            }
            if alg.key_type() == "AKP" {
                let name = key
                    .algorithm()
                    .map_or_else(|| alg.name(), |pinned| pinned.as_str());
                obj.insert(String::from("alg"), Value::String(name.to_owned()));
            } else if let Some(pinned) = key.algorithm() {
                obj.insert(
                    String::from("alg"),
                    Value::String(pinned.as_str().to_owned()),
                );
            }
        }
    }
    obj.insert(String::from("use"), Value::String(String::from("sig")));
    if let Some(kid) = key.key_id() {
        obj.insert(String::from("kid"), Value::String(kid.as_str().to_owned()));
    }
    if let Some(nbf) = key.valid_from() {
        obj.insert(String::from("nbf"), Value::from(to_numeric_date(nbf)));
    }
    if let Some(exp) = key.valid_until() {
        obj.insert(String::from("exp"), Value::from(to_numeric_date(exp)));
    }
    Value::Object(obj)
}

/// Unconditionally rejects private JWK members, symmetric `oct` keys, `none`,
/// and `HS*` algorithms on every JWK object before non-signing filtering runs.
fn reject_forbidden_jwk_members(obj: &Map<String, Value>) -> Result<(), ExternalKeyError> {
    for forbidden in PRIVATE_JWK_MEMBERS {
        if obj.contains_key(forbidden) {
            return Err(ExternalKeyError::PrivateMemberPresent);
        }
    }
    let kty = obj
        .get("kty")
        .and_then(Value::as_str)
        .ok_or(ExternalKeyError::Malformed)?;
    if kty == "oct" {
        return Err(ExternalKeyError::PrivateMemberPresent);
    }
    if let Some(alg_val) = obj.get("alg") {
        let alg = alg_val
            .as_str()
            .ok_or(ExternalKeyError::UnsupportedAlgorithm)?;
        if alg.eq_ignore_ascii_case("none")
            || (alg.len() >= 2 && alg.as_bytes()[..2].eq_ignore_ascii_case(b"HS"))
        {
            return Err(ExternalKeyError::ForbiddenAlgorithm);
        }
    }
    Ok(())
}

/// Reports whether a JWK object declares a non-signing usage (`use != "sig"` or
/// `key_ops` excluding `"verify"`), returning `Err` if `use` or `key_ops` is
/// structurally malformed.
fn is_non_signing_jwk(obj: &Map<String, Value>) -> Result<bool, ExternalKeyError> {
    if let Some(use_val) = obj.get("use") {
        let use_str = use_val.as_str().ok_or(ExternalKeyError::Malformed)?;
        if use_str != "sig" {
            return Ok(true);
        }
    }
    if let Some(key_ops_val) = obj.get("key_ops") {
        let ops = key_ops_val.as_array().ok_or(ExternalKeyError::Malformed)?;
        if ops.len() > MAX_KEY_OPS_LEN {
            return Err(ExternalKeyError::Malformed);
        }
        let mut has_verify = false;
        for op in ops {
            let op_str = op.as_str().ok_or(ExternalKeyError::Malformed)?;
            if op_str == "verify" {
                has_verify = true;
            }
        }
        if !has_verify {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Parses one signing-eligible JWK object into an [`ExternalPublicKey`].
fn parse_signing_jwk(obj: &Map<String, Value>) -> Result<ExternalPublicKey, ExternalKeyError> {
    let key_id = match obj.get("kid") {
        None => None,
        Some(value) => {
            let raw = value.as_str().ok_or(ExternalKeyError::InvalidKeyId)?;
            Some(KeyId::parse(raw).map_err(|_| ExternalKeyError::InvalidKeyId)?)
        }
    };

    let valid_from = parse_optional_timestamp(obj.get("nbf"))?;
    let valid_until = parse_optional_timestamp(obj.get("exp"))?;

    let kty = obj
        .get("kty")
        .and_then(Value::as_str)
        .ok_or(ExternalKeyError::UnsupportedKeyType)?;

    let (algorithm, material) = match kty {
        "RSA" => parse_rsa_jwk(obj)?,
        "EC" | "OKP" | "AKP" => {
            let native = PublicKeyMaterial::from_jwk_object(obj).map_err(map_jwk_error)?;
            let algorithm = match obj.get("alg") {
                None => None,
                Some(value) => {
                    let alg_str = value
                        .as_str()
                        .ok_or(ExternalKeyError::UnsupportedAlgorithm)?;
                    Some(
                        ExternalAlgorithm::parse_jws_alg(alg_str)
                            .ok_or(ExternalKeyError::UnsupportedAlgorithm)?,
                    )
                }
            };
            (algorithm, ExternalKeyMaterial::Native(native))
        }
        _ => return Err(ExternalKeyError::UnsupportedKeyType),
    };

    ExternalPublicKey::new(key_id, algorithm, material, valid_from, valid_until)
}

/// Parses an RSA public JWK (`kty == "RSA"`), enforcing canonical unpadded
/// base64url `n` and `e` and restricting optional `alg` to `RS256` or `PS256`.
fn parse_rsa_jwk(
    obj: &Map<String, Value>,
) -> Result<(Option<ExternalAlgorithm>, ExternalKeyMaterial), ExternalKeyError> {
    if obj.contains_key("crv")
        || obj.contains_key("x")
        || obj.contains_key("y")
        || obj.contains_key("pub")
    {
        return Err(ExternalKeyError::InvalidKeyMaterial);
    }

    // Enforce RFC 7517 section 4.3 for verification-only public keys: when
    // `key_ops` is present on a signing key, permit only a single `"verify"`.
    if let Some(key_ops) = obj.get("key_ops") {
        let ops = key_ops
            .as_array()
            .ok_or(ExternalKeyError::UnsupportedKeyOps)?;
        if ops.len() != 1 || ops[0].as_str() != Some("verify") {
            return Err(ExternalKeyError::UnsupportedKeyOps);
        }
    }

    let algorithm = match obj.get("alg") {
        None => None,
        Some(value) => match value.as_str() {
            Some("RS256") => Some(ExternalAlgorithm::Rs256),
            Some("PS256") => Some(ExternalAlgorithm::Ps256),
            _ => return Err(ExternalKeyError::UnsupportedAlgorithm),
        },
    };

    let n_bytes = decode_bounded_canonical_base64url(obj.get("n"), MAX_RSA_MODULUS_B64_LEN)?;
    let e_bytes = decode_bounded_canonical_base64url(obj.get("e"), MAX_RSA_EXPONENT_B64_LEN)?;
    let rsa_key = carozo_crypto::RsaVerifyingKey::from_components_be(&n_bytes, &e_bytes)
        .map_err(|_| ExternalKeyError::InvalidKeyMaterial)?;
    Ok((algorithm, ExternalKeyMaterial::Rsa(rsa_key)))
}

/// Decodes a required canonical unpadded base64url JWK parameter whose encoded
/// length is bounded by `max_b64_len`.
fn decode_bounded_canonical_base64url(
    value: Option<&Value>,
    max_b64_len: usize,
) -> Result<Vec<u8>, ExternalKeyError> {
    let encoded = value
        .and_then(Value::as_str)
        .ok_or(ExternalKeyError::InvalidKeyMaterial)?;
    if encoded.is_empty() || encoded.len() > max_b64_len {
        return Err(ExternalKeyError::InvalidKeyMaterial);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ExternalKeyError::InvalidKeyMaterial)?;
    if URL_SAFE_NO_PAD.encode(&decoded) != encoded {
        return Err(ExternalKeyError::InvalidKeyMaterial);
    }
    Ok(decoded)
}

/// Parses an optional NumericDate integer (`nbf` or `exp`) into a
/// [`Timestamp`].
fn parse_optional_timestamp(value: Option<&Value>) -> Result<Option<Timestamp>, ExternalKeyError> {
    match value {
        None => Ok(None),
        Some(raw) => {
            let secs = raw.as_i64().ok_or(ExternalKeyError::Malformed)?;
            let ts = from_numeric_date(secs).ok_or(ExternalKeyError::Malformed)?;
            Ok(Some(ts))
        }
    }
}

/// Maps a native [`JwkError`] from [`PublicKeyMaterial::from_jwk_object`] into
/// [`ExternalKeyError`].
fn map_jwk_error(err: JwkError) -> ExternalKeyError {
    match err {
        JwkError::PrivateMemberPresent => ExternalKeyError::PrivateMemberPresent,
        JwkError::UnsupportedKeyType => ExternalKeyError::UnsupportedKeyType,
        JwkError::UnsupportedCurve => ExternalKeyError::UnsupportedCurve,
        JwkError::UnsupportedAlgorithm => ExternalKeyError::UnsupportedAlgorithm,
        JwkError::UnsupportedUse => ExternalKeyError::UnsupportedKeyOps,
        JwkError::InvalidKeyId => ExternalKeyError::InvalidKeyId,
        JwkError::InvalidKeyMaterial => ExternalKeyError::InvalidKeyMaterial,
        JwkError::EmptyKeySet => ExternalKeyError::EmptyKeySet,
        JwkError::TooManyKeys => ExternalKeyError::TooManyKeys,
        JwkError::DuplicateKeyId => ExternalKeyError::DuplicateKeyId,
        JwkError::Malformed => ExternalKeyError::Malformed,
        JwkError::InvalidValidityWindow => ExternalKeyError::InvalidValidityWindow,
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use proptest::prelude::*;

    use super::*;

    /// RFC 7520 Section 3.3 (Figure 3) 2048-bit RSA modulus and exponent.
    const RFC7520_N_B64: &str = concat!(
        "n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT",
        "-O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqV",
        "wGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-",
        "oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde",
        "3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuC",
        "LqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5g",
        "HdrNP5zw"
    );
    const RFC7520_E_B64: &str = "AQAB";
    const RFC7520_SIGNING_INPUT: &str = concat!(
        "eyJhbGciOiJSUzI1NiIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9.",
        "SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IH",
        "lvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBk",
        "b24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcm",
        "UgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4"
    );
    const RFC7520_RS256_SIG_B64: &str = concat!(
        "MRjdkly7_-oTPTS3AXP41iQIGKa80A0ZmTuV5MEaHoxnW2e5CZ5NlKtainoFmK",
        "ZopdHM1O2U4mwzJdQx996ivp83xuglII7PNDi84wnB-BDkoBwA78185hX-Es4J",
        "IwmDLJK3lfWRa-XtL0RnltuYv746iYTh_qHRD68BNt1uSNCrUCTJDt5aAE6x8w",
        "W1Kt9eRo4QPocSadnHXFxnt8Is9UzpERV0ePPQdLuW3IS_de3xyIrDaLGdjluP",
        "xUAhb6L2aXic1U12podGU0KLUQSE_oI-ZnmKJ3F4uOZDnd6QZWJushZ41Axf_f",
        "cIe8u9ipH84ogoree7vjbU5y18kDquDg"
    );

    /// Paired RSA-2048 RS256 and PS256 verification test vector.
    const PAIRED_MESSAGE: &[u8] = b"iam-tls rsa webpki verification vector";
    const PAIRED_N_HEX: &str = "\
        9148fbca29808d5780454326140160a49b5a7bd5baddd5b751ca63afabe3df\
        43fe08567cd3dd8693ec152cdb6e9b72bea94d687f3a087cb488e737149824b6f10cbcae42fba28c\
        1292eed697f5aa9bf4edb906dff187976bbc15ec8bd28616494048e4e51973b7be205df132ba32a3\
        c3fc581fbad8dd713e8c4cf0c7e2822e2fc47b42a1f730b5418cf12e081fe9def30e4ac424f709e6\
        3747b2080485c12fc3983bec536c8d06fbe46b156b98ee6e4ea7effac54dad075a47f7f41ad58083\
        46840c298428b6c8ac576885841032d62d58f8f3ce2b7406c2c22c30620905d748aa26924e204296\
        2cfd74646b1f832dbe6103f546d573409fc2c4be4c411980f9";
    const PAIRED_RS256_SIG_HEX: &str = "\
        2577520e850ee90e43935ec7d7b156c08ce7d3283991ff44d56fd9895f2adc8cccbf4bd94333c003\
        1e83e685e3a634055f0af7f64b3a5ac24c5909039ff5c11c92ccf4cab3d1cb0fdc82a21349c0e895\
        8881fcd4ff2107e0cab79beee14a184eab9304c2b98bbea32f53d247f0dfab5c5fd5d79c134edd7a\
        c33c7286db2a9dbab8a0cd324bb11c0e3bb2a638ba873654ac39fc7e99dfe27236ea73707e713d1c\
        d513af2a303a259b33c4d79e5f4ce4ca1e5de9ad973170fc63dc6af954645e3ebc96dd4c093c0a00\
        49858de23b5e11361fdbddd6c8f566ab572f60a647919f106c96a031f595296a1b95914ac60dd153\
        2fdeac53d191c470030461516dcd8524";
    const PAIRED_PS256_SIG_HEX: &str = "\
        1b05fb5c1316178d994c66fd80b8a41c408c4ebf81383909f082613811ee15e028afd4b3c62a561e\
        f5dd676a925f48efa54db55dad49631c230f856275ee181156385b9576c8ea9ef32e9b4e7621ecf3\
        f51c7ecceb570b19aeea3fc0e70a7caae68601da5e97fde30ecc89b7fb0c6884cb575d8e8ba98ac5\
        cd7fbc945a16c7b443b5dc415acf05acc3050273d339a606710cdba88db045625ec318fa66c303df\
        496d1467db61f1adc246fa63db90db30d252ef50010163619e8a0316ac66ab3255d03807e5a5ced0\
        bcd32a1eb12ddda6f2583b4efa7887e9eb9dcf6d6cd660ba836f8a0b1ebfe702b96180b08917d10d\
        e05a3862b1b4761361e9cbf4bf862705";

    fn decode_hex(hex: &str) -> Vec<u8> {
        let filtered: Vec<u8> = hex
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        let mut out = Vec::with_capacity(filtered.len() / 2);
        for pair in filtered.chunks_exact(2) {
            let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    fn es256_jwk_json(kid: Option<&str>, seed: u8, alg: Option<&str>) -> String {
        let sk = carozo_crypto::Es256SigningKey::from_scalar([seed.max(1); 32]).unwrap();
        let (x, y) = sk.public_key().coordinates();
        let mut obj = serde_json::Map::new();
        obj.insert("kty".to_owned(), Value::String("EC".to_owned()));
        obj.insert("crv".to_owned(), Value::String("P-256".to_owned()));
        obj.insert("x".to_owned(), Value::String(URL_SAFE_NO_PAD.encode(x)));
        obj.insert("y".to_owned(), Value::String(URL_SAFE_NO_PAD.encode(y)));
        obj.insert("use".to_owned(), Value::String("sig".to_owned()));
        if let Some(k) = kid {
            obj.insert("kid".to_owned(), Value::String(k.to_owned()));
        }
        if let Some(a) = alg {
            obj.insert("alg".to_owned(), Value::String(a.to_owned()));
        }
        Value::Object(obj).to_string()
    }

    #[test]
    fn external_algorithm_parses_strict_allowlist_only() {
        let accepted = [
            ("ES256", ExternalAlgorithm::Es256, "ES256"),
            ("ES384", ExternalAlgorithm::Es384, "ES384"),
            ("Ed25519", ExternalAlgorithm::Ed25519, "Ed25519"),
            ("EdDSA", ExternalAlgorithm::Ed25519, "Ed25519"),
            ("RS256", ExternalAlgorithm::Rs256, "RS256"),
            ("PS256", ExternalAlgorithm::Ps256, "PS256"),
            ("ML-DSA-44", ExternalAlgorithm::MlDsa44, "ML-DSA-44"),
            ("ML-DSA-65", ExternalAlgorithm::MlDsa65, "ML-DSA-65"),
            ("ML-DSA-87", ExternalAlgorithm::MlDsa87, "ML-DSA-87"),
        ];
        for (raw, expected, canonical) in accepted {
            let parsed = ExternalAlgorithm::parse_jws_alg(raw).expect("accepted alg");
            assert_eq!(parsed, expected);
            assert_eq!(parsed.as_str(), canonical);
            assert_eq!(parsed.to_string(), canonical);
        }

        for rejected in [
            "", "none", "NONE", "None", "HS256", "HS384", "HS512", "RS384", "RS512", "PS384",
            "PS512", "ES512", "Ed448", "RSA1_5",
        ] {
            assert_eq!(
                ExternalAlgorithm::parse_jws_alg(rejected),
                None,
                "must reject {rejected:?}"
            );
        }
    }

    #[test]
    fn parses_and_verifies_rsa_and_native_keys_in_external_jwks() {
        let paired_n_b64 = URL_SAFE_NO_PAD.encode(decode_hex(PAIRED_N_HEX));
        let es256_sk = carozo_crypto::Es256SigningKey::from_scalar([0x21_u8; 32]).unwrap();
        let (es256_x, es256_y) = es256_sk.public_key().coordinates();
        let es384_sk = carozo_crypto::Es384SigningKey::from_scalar([0x22_u8; 48]).unwrap();
        let (es384_x, es384_y) = es384_sk.public_key().coordinates();
        let ed_sk = carozo_crypto::Ed25519SigningKey::from_seed([0x23_u8; 32]);
        let mldsa_sk = carozo_crypto::MlDsaSigningKey::from_seed(
            carozo_crypto::MlDsaVariant::MlDsa44,
            [0x24_u8; 32],
        );

        let jwks = serde_json::json!({
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "rsa-unpinned",
                    "use": "sig",
                    "n": paired_n_b64,
                    "e": "AQAB"
                },
                {
                    "kty": "RSA",
                    "kid": "rsa-rs256-pinned",
                    "use": "sig",
                    "alg": "RS256",
                    "n": RFC7520_N_B64,
                    "e": RFC7520_E_B64,
                    "nbf": 1000,
                    "exp": 2000
                },
                {
                    "kty": "RSA",
                    "kid": "enc-skipped",
                    "use": "enc",
                    "alg": "RSA-OAEP-256",
                    "n": RFC7520_N_B64,
                    "e": RFC7520_E_B64
                },
                {
                    "kty": "RSA",
                    "kid": "key-ops-enc-skipped",
                    "key_ops": ["encrypt", "wrapKey"],
                    "n": RFC7520_N_B64,
                    "e": RFC7520_E_B64
                },
                {
                    "kty": "EC",
                    "crv": "P-256",
                    "kid": "es256-1",
                    "use": "sig",
                    "alg": "ES256",
                    "x": URL_SAFE_NO_PAD.encode(es256_x),
                    "y": URL_SAFE_NO_PAD.encode(es256_y)
                },
                {
                    "kty": "EC",
                    "crv": "P-384",
                    "kid": "es384-1",
                    "key_ops": ["verify"],
                    "x": URL_SAFE_NO_PAD.encode(es384_x),
                    "y": URL_SAFE_NO_PAD.encode(es384_y)
                },
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "kid": "ed-1",
                    "alg": "EdDSA",
                    "x": URL_SAFE_NO_PAD.encode(ed_sk.public_key().as_bytes())
                },
                {
                    "kty": "AKP",
                    "kid": "mldsa-1",
                    "alg": "ML-DSA-44",
                    "pub": URL_SAFE_NO_PAD.encode(mldsa_sk.public_key().as_bytes())
                }
            ]
        })
        .to_string();

        let key_set = ExternalKeySet::parse_jwks_json(&jwks).expect("valid external JWKS");
        assert_eq!(key_set.keys().len(), 6);

        let now = Timestamp::from_millis(1_500_000);

        // Unpinned RSA supports both RS256 and PS256.
        let rsa_unpinned = key_set
            .select(
                Some(&KeyId::parse("rsa-unpinned").unwrap()),
                ExternalAlgorithm::Rs256,
                now,
            )
            .expect("select RS256");
        assert!(rsa_unpinned.supports_algorithm(ExternalAlgorithm::Rs256));
        assert!(rsa_unpinned.supports_algorithm(ExternalAlgorithm::Ps256));
        assert!(!rsa_unpinned.supports_algorithm(ExternalAlgorithm::Es256));
        let rs_sig = decode_hex(PAIRED_RS256_SIG_HEX);
        let ps_sig = decode_hex(PAIRED_PS256_SIG_HEX);
        assert!(rsa_unpinned.verify(ExternalAlgorithm::Rs256, PAIRED_MESSAGE, &rs_sig));
        assert!(rsa_unpinned.verify(ExternalAlgorithm::Ps256, PAIRED_MESSAGE, &ps_sig));
        assert!(!rsa_unpinned.verify(ExternalAlgorithm::Ps256, PAIRED_MESSAGE, &rs_sig));
        assert!(!rsa_unpinned.verify(ExternalAlgorithm::Rs256, PAIRED_MESSAGE, &ps_sig));

        // Pinned RS256 key rejects PS256 and respects [nbf, exp).
        let pinned_kid = KeyId::parse("rsa-rs256-pinned").unwrap();
        assert!(
            key_set
                .select(Some(&pinned_kid), ExternalAlgorithm::Ps256, now)
                .is_none()
        );
        assert!(
            key_set
                .select(
                    Some(&pinned_kid),
                    ExternalAlgorithm::Rs256,
                    Timestamp::from_millis(999_999)
                )
                .is_none()
        );
        assert!(
            key_set
                .select(
                    Some(&pinned_kid),
                    ExternalAlgorithm::Rs256,
                    Timestamp::from_millis(2_000_000)
                )
                .is_none()
        );
        let pinned_key = key_set
            .select(
                Some(&pinned_kid),
                ExternalAlgorithm::Rs256,
                Timestamp::from_millis(1_000_000),
            )
            .expect("valid at exact nbf");
        let rfc7520_sig = URL_SAFE_NO_PAD.decode(RFC7520_RS256_SIG_B64).unwrap();
        assert!(pinned_key.verify(
            ExternalAlgorithm::Rs256,
            RFC7520_SIGNING_INPUT.as_bytes(),
            &rfc7520_sig
        ));
        assert!(!pinned_key.verify(
            ExternalAlgorithm::Ps256,
            RFC7520_SIGNING_INPUT.as_bytes(),
            &rfc7520_sig
        ));

        // Verify native keys through ExternalPublicKey::verify.
        let msg = b"external native payload";
        let es256_key = key_set
            .select(
                Some(&KeyId::parse("es256-1").unwrap()),
                ExternalAlgorithm::Es256,
                now,
            )
            .unwrap();
        assert!(es256_key.verify(ExternalAlgorithm::Es256, msg, &es256_sk.sign(msg)));
        assert!(!es256_key.verify(ExternalAlgorithm::Es384, msg, &es256_sk.sign(msg)));

        let es384_key = key_set
            .select(
                Some(&KeyId::parse("es384-1").unwrap()),
                ExternalAlgorithm::Es384,
                now,
            )
            .unwrap();
        assert!(es384_key.verify(ExternalAlgorithm::Es384, msg, &es384_sk.sign(msg)));

        let ed_key = key_set
            .select(
                Some(&KeyId::parse("ed-1").unwrap()),
                ExternalAlgorithm::Ed25519,
                now,
            )
            .unwrap();
        assert!(ed_key.verify(ExternalAlgorithm::Ed25519, msg, &ed_sk.sign(msg)));

        let mldsa_key = key_set
            .select(
                Some(&KeyId::parse("mldsa-1").unwrap()),
                ExternalAlgorithm::MlDsa44,
                now,
            )
            .unwrap();
        assert!(mldsa_key.verify(ExternalAlgorithm::MlDsa44, msg, &mldsa_sk.sign(msg)));
    }

    #[test]
    fn unconditionally_rejects_private_members_oct_and_forbidden_algorithms_even_on_enc_keys() {
        for member in PRIVATE_JWK_MEMBERS {
            let jwks = format!(
                r#"{{"keys":[{{"kty":"RSA","use":"enc","n":"{RFC7520_N_B64}","e":"AQAB","{member}":"AAAA"}}]}}"#
            );
            assert_eq!(
                ExternalKeySet::parse_jwks_json(&jwks),
                Err(ExternalKeyError::PrivateMemberPresent),
                "must reject private member {member} even on enc key"
            );
        }

        let oct_jwks = r#"{"keys":[{"kty":"oct","use":"enc","kid":"sym-1"}]}"#;
        assert_eq!(
            ExternalKeySet::parse_jwks_json(oct_jwks),
            Err(ExternalKeyError::PrivateMemberPresent)
        );

        for forbidden_alg in ["none", "NONE", "HS256", "HS384", "HS512", "hs256"] {
            let jwks = format!(
                r#"{{"keys":[{{"kty":"RSA","use":"enc","alg":"{forbidden_alg}","n":"{RFC7520_N_B64}","e":"AQAB"}}]}}"#
            );
            assert_eq!(
                ExternalKeySet::parse_jwks_json(&jwks),
                Err(ExternalKeyError::ForbiddenAlgorithm),
                "must reject forbidden alg {forbidden_alg} even on enc key"
            );
        }
    }

    #[test]
    fn rejects_malformed_oversized_duplicate_and_ambiguous_key_sets() {
        // Empty and oversized documents.
        assert_eq!(
            ExternalKeySet::parse_jwks_json(""),
            Err(ExternalKeyError::Malformed)
        );
        let oversized = " ".repeat(MAX_EXTERNAL_JWKS_BYTES + 1);
        assert_eq!(
            ExternalKeySet::parse_jwks_json(&oversized),
            Err(ExternalKeyError::Malformed)
        );

        // Duplicate JSON keys.
        let dup_json =
            format!(r#"{{"keys":[{{"kty":"RSA","kty":"RSA","n":"{RFC7520_N_B64}","e":"AQAB"}}]}}"#);
        assert_eq!(
            ExternalKeySet::parse_jwks_json(&dup_json),
            Err(ExternalKeyError::Malformed)
        );

        // Duplicate `kid` values.
        let k1 = es256_jwk_json(Some("same-kid"), 1, Some("ES256"));
        let k2 = es256_jwk_json(Some("same-kid"), 2, Some("ES256"));
        assert_eq!(
            ExternalKeySet::parse_jwks_json(&format!(r#"{{"keys":[{k1},{k2}]}}"#)),
            Err(ExternalKeyError::DuplicateKeyId)
        );

        // All entries skipped -> EmptyKeySet.
        let only_enc =
            format!(r#"{{"keys":[{{"kty":"RSA","use":"enc","n":"{RFC7520_N_B64}","e":"AQAB"}}]}}"#);
        assert_eq!(
            ExternalKeySet::parse_jwks_json(&only_enc),
            Err(ExternalKeyError::EmptyKeySet)
        );

        // Inverted validity window nbf >= exp.
        let bad_window = format!(
            r#"{{"keys":[{{"kty":"RSA","n":"{RFC7520_N_B64}","e":"AQAB","nbf":2000,"exp":2000}}]}}"#
        );
        assert_eq!(
            ExternalKeySet::parse_jwks_json(&bad_window),
            Err(ExternalKeyError::InvalidValidityWindow)
        );

        // Unsupported RSA algorithm RS384.
        let rs384 = format!(
            r#"{{"keys":[{{"kty":"RSA","alg":"RS384","n":"{RFC7520_N_B64}","e":"AQAB"}}]}}"#
        );
        assert_eq!(
            ExternalKeySet::parse_jwks_json(&rs384),
            Err(ExternalKeyError::UnsupportedAlgorithm)
        );

        // Leading-zero RSA exponent (`[0x00, 0x01, 0x00, 0x01]` -> `AAEAAQ`) and
        // padded base64url (`AQAB=`) must fail.
        let leading_zero_e =
            format!(r#"{{"keys":[{{"kty":"RSA","n":"{RFC7520_N_B64}","e":"AAEAAQ"}}]}}"#);
        assert_eq!(
            ExternalKeySet::parse_jwks_json(&leading_zero_e),
            Err(ExternalKeyError::InvalidKeyMaterial)
        );
        let padded_e = format!(r#"{{"keys":[{{"kty":"RSA","n":"{RFC7520_N_B64}","e":"AQAB="}}]}}"#);
        assert_eq!(
            ExternalKeySet::parse_jwks_json(&padded_e),
            Err(ExternalKeyError::InvalidKeyMaterial)
        );

        // Invalid `key_ops` carrying `"sign"` or duplicate `"verify"` on a signing key.
        let bad_key_ops = format!(
            r#"{{"keys":[{{"kty":"RSA","key_ops":["verify","sign"],"n":"{RFC7520_N_B64}","e":"AQAB"}}]}}"#
        );
        assert_eq!(
            ExternalKeySet::parse_jwks_json(&bad_key_ops),
            Err(ExternalKeyError::UnsupportedKeyOps)
        );

        // Direct construction rejects mismatched algorithm and material.
        let sk = carozo_crypto::Es256SigningKey::from_scalar([0x44_u8; 32]).unwrap();
        let (x, y) = sk.public_key().coordinates();
        assert_eq!(
            ExternalPublicKey::new(
                None,
                Some(ExternalAlgorithm::Rs256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(x, y).unwrap()),
                None,
                None,
            ),
            Err(ExternalKeyError::AlgorithmMismatch)
        );

        // More than 64 raw entries rejected.
        let enc_entry = r#"{"kty":"RSA","use":"enc","n":"AQAB","e":"AQAB"}"#;
        let many_raw = vec![enc_entry; MAX_EXTERNAL_JWKS_RAW_ENTRIES + 1].join(",");
        assert_eq!(
            ExternalKeySet::parse_jwks_json(&format!(r#"{{"keys":[{many_raw}]}}"#)),
            Err(ExternalKeyError::TooManyEntries)
        );

        // More than 32 signing keys rejected.
        let signing_entries: Vec<String> = (1_u8..=33)
            .map(|i| es256_jwk_json(Some(&format!("k-{i}")), i, Some("ES256")))
            .collect();
        assert_eq!(
            ExternalKeySet::parse_jwks_json(&format!(
                r#"{{"keys":[{}]}}"#,
                signing_entries.join(",")
            )),
            Err(ExternalKeyError::TooManyKeys)
        );

        // Kidless select fails closed when two valid keys match the same algorithm,
        // and succeeds once one expires leaving a unique valid key.
        let valid_first = format!(
            r#"{{"kty":"RSA","kid":"k1","n":"{RFC7520_N_B64}","e":"AQAB","nbf":100,"exp":200}}"#
        );
        let valid_second = format!(
            r#"{{"kty":"RSA","kid":"k2","n":"{RFC7520_N_B64}","e":"AQAB","nbf":150,"exp":300}}"#
        );
        let key_set = ExternalKeySet::parse_jwks_json(&format!(
            r#"{{"keys":[{valid_first},{valid_second}]}}"#
        ))
        .expect("two keys with distinct kids");
        assert!(
            key_set
                .select(
                    None,
                    ExternalAlgorithm::Rs256,
                    Timestamp::from_millis(175_000)
                )
                .is_none(),
            "ambiguous kidless selection must fail closed"
        );
        let sole = key_set
            .select(
                None,
                ExternalAlgorithm::Rs256,
                Timestamp::from_millis(250_000),
            )
            .expect("unique active key after k1 expires");
        assert_eq!(sole.key_id().map(KeyId::as_str), Some("k2"));
    }

    #[test]
    fn to_jwks_json_round_trips_rsa_native_and_validity_windows() {
        let paired_n = decode_hex(PAIRED_N_HEX);
        let paired_e = vec![0x01, 0x00, 0x01];
        let rsa_key = carozo_crypto::RsaVerifyingKey::from_components_be(&paired_n, &paired_e)
            .expect("valid RSA-2048 key");
        assert_eq!(rsa_key.modulus_be(), paired_n);
        assert_eq!(rsa_key.exponent_be(), paired_e);

        let es256_sk = carozo_crypto::Es256SigningKey::from_scalar([0x41_u8; 32]).unwrap();
        let (es256_x, es256_y) = es256_sk.public_key().coordinates();
        let es384_sk = carozo_crypto::Es384SigningKey::from_scalar([0x42_u8; 48]).unwrap();
        let (es384_x, es384_y) = es384_sk.public_key().coordinates();
        let ed_sk = carozo_crypto::Ed25519SigningKey::from_seed([0x43_u8; 32]);
        let mldsa_sk = carozo_crypto::MlDsaSigningKey::from_seed(
            carozo_crypto::MlDsaVariant::MlDsa44,
            [0x44_u8; 32],
        );

        let original = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("rsa-rs256").unwrap()),
                Some(ExternalAlgorithm::Rs256),
                ExternalKeyMaterial::Rsa(rsa_key.clone()),
                Some(from_numeric_date(1_700_000_000).unwrap()),
                Some(from_numeric_date(1_700_003_600).unwrap()),
            )
            .unwrap(),
            ExternalPublicKey::new(
                Some(KeyId::parse("rsa-ps256").unwrap()),
                Some(ExternalAlgorithm::Ps256),
                ExternalKeyMaterial::Rsa(rsa_key.clone()),
                None,
                None,
            )
            .unwrap(),
            ExternalPublicKey::new(
                Some(KeyId::parse("rsa-unpinned").unwrap()),
                None,
                ExternalKeyMaterial::Rsa(rsa_key),
                None,
                None,
            )
            .unwrap(),
            ExternalPublicKey::new(
                Some(KeyId::parse("ec-256").unwrap()),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(es256_x, es256_y).unwrap()),
                Some(from_numeric_date(1_700_000_000).unwrap()),
                None,
            )
            .unwrap(),
            ExternalPublicKey::new(
                Some(KeyId::parse("ec-384").unwrap()),
                None,
                ExternalKeyMaterial::Native(PublicKeyMaterial::p384(es384_x, es384_y).unwrap()),
                None,
                Some(from_numeric_date(1_800_000_000).unwrap()),
            )
            .unwrap(),
            ExternalPublicKey::new(
                Some(KeyId::parse("ed-1").unwrap()),
                Some(ExternalAlgorithm::Ed25519),
                ExternalKeyMaterial::Native(
                    PublicKeyMaterial::ed25519(ed_sk.public_key().as_bytes()).unwrap(),
                ),
                None,
                None,
            )
            .unwrap(),
            ExternalPublicKey::new(
                Some(KeyId::parse("mldsa-44").unwrap()),
                Some(ExternalAlgorithm::MlDsa44),
                ExternalKeyMaterial::Native(
                    PublicKeyMaterial::ml_dsa(Algorithm::MlDsa44, mldsa_sk.public_key().as_bytes())
                        .unwrap(),
                ),
                None,
                None,
            )
            .unwrap(),
        ])
        .expect("valid external key set");

        let rendered = original.to_jwks_json();
        let reparsed =
            ExternalKeySet::parse_jwks_json(&rendered).expect("rendered JWKS must round-trip");
        assert_eq!(reparsed, original);
    }

    proptest! {
        #[test]
        fn validity_window_matches_half_open_interval(
            nbf_secs in -10_000_i64..10_000_i64,
            span_secs in -500_i64..5_000_i64,
            now_ms in -15_000_000_i64..15_000_000_i64,
        ) {
            let nbf = from_numeric_date(nbf_secs).unwrap();
            let exp = from_numeric_date(nbf_secs + span_secs).unwrap();
            let sk = carozo_crypto::Es256SigningKey::from_scalar([0x11_u8; 32]).unwrap();
            let (x, y) = sk.public_key().coordinates();
            let mat = ExternalKeyMaterial::Native(PublicKeyMaterial::p256(x, y).unwrap());
            let built = ExternalPublicKey::new(None, Some(ExternalAlgorithm::Es256), mat, Some(nbf), Some(exp));
            if span_secs <= 0 {
                prop_assert_eq!(built, Err(ExternalKeyError::InvalidValidityWindow));
            } else {
                let key = built.expect("nbf < exp is valid");
                let now = Timestamp::from_millis(now_ms);
                let expected = now_ms >= nbf.as_millis() && now_ms < exp.as_millis();
                prop_assert_eq!(key.is_valid_at(now), expected);
            }
        }

        #[test]
        fn kidless_select_succeeds_iff_exactly_one_key_matches(
            n_es256 in 0_usize..=4,
            n_ed25519 in 0_usize..=4,
        ) {
            prop_assume!(n_es256 + n_ed25519 > 0);
            let mut keys = Vec::new();
            for i in 0..n_es256 {
                let sk = carozo_crypto::Es256SigningKey::from_scalar([(i as u8) + 1; 32]).unwrap();
                let (x, y) = sk.public_key().coordinates();
                keys.push(ExternalPublicKey::new(
                    Some(KeyId::parse(&format!("es-{i}")).unwrap()),
                    Some(ExternalAlgorithm::Es256),
                    ExternalKeyMaterial::Native(PublicKeyMaterial::p256(x, y).unwrap()),
                    None,
                    None,
                ).unwrap());
            }
            for i in 0..n_ed25519 {
                let sk = carozo_crypto::Ed25519SigningKey::from_seed([(i as u8) + 10; 32]);
                keys.push(ExternalPublicKey::new(
                    Some(KeyId::parse(&format!("ed-{i}")).unwrap()),
                    Some(ExternalAlgorithm::Ed25519),
                    ExternalKeyMaterial::Native(PublicKeyMaterial::ed25519(sk.public_key().as_bytes()).unwrap()),
                    None,
                    None,
                ).unwrap());
            }
            let set = ExternalKeySet::new(keys).unwrap();
            let now = Timestamp::from_millis(1_000_000);
            prop_assert_eq!(set.select(None, ExternalAlgorithm::Es256, now).is_some(), n_es256 == 1);
            prop_assert_eq!(set.select(None, ExternalAlgorithm::Ed25519, now).is_some(), n_ed25519 == 1);
            prop_assert!(set.select(None, ExternalAlgorithm::Rs256, now).is_none());
        }

        #[test]
        fn parse_jws_alg_never_accepts_none_or_hmac(suffix in "[0-9A-Za-z_-]{0,8}") {
            let hs = format!("HS{suffix}");
            prop_assert_eq!(ExternalAlgorithm::parse_jws_alg(&hs), None);
            let none_variant = format!("none{suffix}");
            prop_assert_eq!(ExternalAlgorithm::parse_jws_alg(&none_variant), None);
        }

        #[test]
        fn any_private_jwk_member_is_always_rejected(
            member_idx in 0_usize..PRIVATE_JWK_MEMBERS.len(),
            is_enc in any::<bool>(),
            val in "[A-Za-z0-9_-]{1,16}",
        ) {
            let member = PRIVATE_JWK_MEMBERS[member_idx];
            let use_val = if is_enc { "enc" } else { "sig" };
            let jwks = format!(
                r#"{{"keys":[{{"kty":"RSA","use":"{use_val}","n":"{RFC7520_N_B64}","e":"AQAB","{member}":"{val}"}}]}}"#
            );
            prop_assert_eq!(
                ExternalKeySet::parse_jwks_json(&jwks),
                Err(ExternalKeyError::PrivateMemberPresent)
            );
        }
    }
}
