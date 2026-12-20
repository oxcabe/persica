//! The independent reader for one compact access token.
//!
//! This module splits a compact serialization into three segments, decodes each
//! segment with `base64`, parses the header and the claims with duplicate-key
//! rejection, rebuilds the signing input from the bytes that the server sent,
//! and verifies the signature with a public key rebuilt from the coordinates
//! that the key set publishes. This reader shares no code with the server
//! serializer, so a defect in that serializer cannot hide behind an identical
//! defect here.
//!
//! Each rule is a pure function over a received string and a parsed key set, so
//! a corpus test exercises a rule with the document that carries the attack and
//! nothing else.
//!
//! # Security Invariant
//!
//! This module verifies the signature over the header and payload segments
//! exactly as they arrive. It parses the payload into a JSON object only to
//! inspect claims or describe a refusal, never to accept a re-encoded token.
//! Every failure names a rule and a member, never a segment, a claim value, or
//! a coordinate, so a report discloses no key material and echoes no received
//! text. Every scan is bounded by [`MAX_TOKEN_BYTES`], [`MAX_SEGMENT_BYTES`],
//! or `MAX_JSON_DEPTH`. When a header or payload fails to parse or omits a
//! prerequisite member, every dependent assertion fails explicitly instead of
//! passing.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo::PRIVATE_JWK_MEMBERS;
use carozo_crypto::{
    ED25519_KEY_LENGTH, ED25519_SIGNATURE_LENGTH, ES384_COORDINATE_LENGTH, ES384_SIGNATURE_LENGTH,
    Ed25519PublicKey, Es256PublicKey, Es384PublicKey, MlDsaPublicKey, MlDsaVariant,
};
use serde_json::{Map, Value};

use crate::check::{Assertion, Failure};

/// The rule that the token is not three canonical base64url segments.
pub const TOKEN_FORM: &str = "token.form";
/// The rule that the header is not a JSON object, carries a duplicate JSON key,
/// or carries an unsupported extension or embedded key member.
pub const TOKEN_HEADER: &str = "token.header";
/// The rule that the header names an algorithm other than `ES256`, `Ed25519`,
/// `ES384`, `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`.
pub const TOKEN_ALG: &str = "token.alg";
/// The rule that the header names a type other than `at+jwt`.
pub const TOKEN_TYPE: &str = "token.typ";
/// The rule that the header names no published key, or that the key set
/// publishes zero or multiple entries for that identifier.
pub const TOKEN_KID: &str = "token.kid";
/// The rule that the published entry is not a valid public key matching the
/// header algorithm.
pub const TOKEN_KEY: &str = "token.key";
/// The rule that the payload is a re-encoding of the parsed form, so the
/// signature covers a byte string that the server never sent.
pub const TOKEN_PAYLOAD_ENCODING: &str = "token.payload-encoding";
/// The rule that the signature does not verify over the received bytes.
pub const TOKEN_SIGNATURE: &str = "token.signature";
/// The rule that the payload is not a JSON object or carries a duplicate key.
pub const TOKEN_CLAIMS: &str = "token.claims";
/// The rule that a required claim is absent.
pub const TOKEN_CLAIM_ABSENT: &str = "token.claim-absent";
/// The rule that a claim has the wrong JSON type.
pub const TOKEN_CLAIM_TYPE: &str = "token.claim-type";
/// The rule that the issuer claim differs from the configured issuer.
pub const TOKEN_ISSUER: &str = "token.issuer";
/// The rule that the audience claim differs from the registered audience.
pub const TOKEN_AUDIENCE: &str = "token.audience";
/// The rule that the subject claim is empty or differs from the expected value.
pub const TOKEN_SUBJECT: &str = "token.subject";
/// The rule that the client claim differs from the registered client.
pub const TOKEN_CLIENT: &str = "token.client";
/// The rule that the scope claim differs from the registered scope.
pub const TOKEN_SCOPE: &str = "token.scope";
/// The rule that the token identifier is empty.
pub const TOKEN_JTI: &str = "token.jti";
/// The rule that the token timestamps fail lifetime or freshness checks.
pub const TOKEN_LIFETIME: &str = "token.lifetime";

/// The longest compact token that the reader accepts, in bytes.
///
/// This bound matches `carozo` (`16,384` bytes), accommodating `ML-DSA-87`
/// signatures while preventing unbounded allocation or scan time.
pub const MAX_TOKEN_BYTES: usize = 16_384;

/// The longest single segment that the reader accepts, in bytes.
///
/// This bound is half of [`MAX_TOKEN_BYTES`] (`8,192` bytes), so one segment
/// cannot claim the entire token budget while accommodating base64url-encoded
/// `ML-DSA-87` signatures (`6,170` bytes).
pub const MAX_SEGMENT_BYTES: usize = 8_192;

/// The maximum JSON nesting depth that the duplicate-key scanner accepts.
const MAX_JSON_DEPTH: usize = 32;

/// The maximum future clock skew tolerated for `iat` when `now` is supplied,
/// in seconds.
const MAX_IAT_SKEW_SECONDS: u64 = 60;

/// The length of one coordinate of a P-256 point, in bytes.
const COORDINATE_BYTES: usize = 32;

/// The length of one `ES256` or `Ed25519` signature, in bytes.
const SIGNATURE_BYTES: usize = ED25519_SIGNATURE_LENGTH;

/// The type that RFC 9068 section 2.1 requires in the header.
const TYPE: &str = "at+jwt";

/// The signing algorithm declared in a token protected header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenAlgorithm {
    /// ECDSA over P-256 with SHA-256 (`ES256`).
    Es256,
    /// RFC 9864 `Ed25519` (deprecated polymorphic `EdDSA` is refused).
    Ed25519,
    /// ECDSA over P-384 with SHA-384 (`ES384`).
    Es384,
    /// FIPS 204 `ML-DSA-44` (RFC 9964).
    MlDsa44,
    /// FIPS 204 `ML-DSA-65` (RFC 9964).
    MlDsa65,
    /// FIPS 204 `ML-DSA-87` (RFC 9964).
    MlDsa87,
}

impl TokenAlgorithm {
    /// Parses a supported access-token signing algorithm from a header `alg`
    /// member.
    ///
    /// # Security Invariant
    ///
    /// Accepts only fully specified `ES256`, `Ed25519`, `ES384`, `ML-DSA-44`,
    /// `ML-DSA-65`, and `ML-DSA-87`, refusing `none`, symmetric algorithms,
    /// case variants, and deprecated polymorphic `EdDSA`.
    fn parse(value: &str) -> Option<Self> {
        match value {
            "ES256" => Some(Self::Es256),
            "Ed25519" => Some(Self::Ed25519),
            "ES384" => Some(Self::Es384),
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            "ML-DSA-87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// Returns the exact raw signature byte length required for this algorithm.
    const fn signature_len(self) -> usize {
        match self {
            Self::Es256 | Self::Ed25519 => SIGNATURE_BYTES,
            Self::Es384 => ES384_SIGNATURE_LENGTH,
            Self::MlDsa44 => MlDsaVariant::MlDsa44.signature_length(),
            Self::MlDsa65 => MlDsaVariant::MlDsa65.signature_length(),
            Self::MlDsa87 => MlDsaVariant::MlDsa87.signature_length(),
        }
    }
}

/// Header parameters that embed or reference key material and must be refused.
const EMBEDDED_KEY_HEADERS: [&str; 4] = ["jwk", "jku", "x5u", "x5c"];

/// The expected values that a compact access token must carry.
///
/// # Security Invariant
///
/// Every field holds an expected value supplied by the verifier rather than a
/// value read from the token. When `now` is `Some`, the verifier enforces both
/// `exp > now` and `iat <= now + 60`. When `subject` is `Some`, the verifier
/// requires `sub` to match byte for byte.
#[derive(Clone, Copy, Debug)]
pub struct Expected<'a> {
    /// The issuer identifier that this deployment publishes.
    pub issuer: &'a str,
    /// The resource indicators that the token names as its audience.
    pub audience: &'a [&'a str],
    /// The scope set that the client registered.
    pub scope: &'a str,
    /// The identifier of the client that requested the grant.
    pub client_id: &'a str,
    /// The lifetime that the deployment records, in seconds.
    pub lifetime_seconds: u64,
    /// The current Unix timestamp in seconds for freshness checks, when
    /// enforced.
    pub now: Option<u64>,
    /// The expected subject identifier, when enforced.
    pub subject: Option<&'a str>,
}

/// Returns the payload claims of one compact token, or `None`.
///
/// This function performs the same split, canonical decode, and duplicate-key
/// check that [`check_token`] performs, so a caller reads the same validated
/// JSON object that the rules inspect.
///
/// # Security Invariant
///
/// The returned map is parsed from a bounded token without duplicate JSON keys,
/// and the caller must treat it as untrusted input. This function verifies no
/// signature; only [`check_token`] proves authenticity.
#[must_use]
pub fn parse_claims(compact: &str) -> Option<Map<String, Value>> {
    let segments = split(compact).ok()?;
    parse_unique_object(&segments.payload_bytes, TOKEN_CLAIMS, "payload").ok()
}

/// States every assertion that one compact token must satisfy.
///
/// The key set is the document that the server publishes at `jwks_uri`, and the
/// signature is verified with the unique entry whose `kid` the header names.
///
/// # Security Invariant
///
/// A token passes only when every assertion holds. If the header or payload
/// fails to parse or omits a prerequisite field, every dependent assertion
/// emits an explicit failure rather than passing silently. The signature is
/// verified over the received header and payload segments, and the public key
/// is rebuilt from a validated P-256, Ed25519, P-384, or ML-DSA entry in the
/// published key set that matches the header algorithm.
#[must_use]
pub fn check_token(compact: &str, expected: &Expected<'_>, key_set: &Value) -> Vec<Assertion> {
    let mut assertions = Vec::new();
    let segments = match split(compact) {
        Ok(segments) => segments,
        Err(failure) => {
            return vec![Assertion::new(
                "the token carries three canonical base64url segments",
                vec![failure],
            )];
        }
    };
    assertions.push(Assertion::new(
        "the token carries three canonical base64url segments",
        Vec::new(),
    ));

    let header = parse_unique_object(&segments.header_bytes, TOKEN_HEADER, "header");
    assertions.push(Assertion::new(
        "the header claims a supported asymmetric algorithm and no unsupported extension",
        header_algorithm(header.as_ref()),
    ));
    assertions.push(Assertion::new(
        "the header names the at+jwt type and a key identifier",
        header_selection(header.as_ref()),
    ));
    assertions.push(Assertion::new(
        "the signature verifies over the bytes that the server sent",
        signature(&segments, header.as_ref(), key_set),
    ));

    let claims = parse_unique_object(&segments.payload_bytes, TOKEN_CLAIMS, "payload");
    assertions.push(Assertion::new(
        "the claims carry the configured issuer and audience",
        claim_identity(claims.as_ref(), expected),
    ));
    assertions.push(Assertion::new(
        "the claims name the registered client, scope, and subject",
        claim_subject(claims.as_ref(), expected),
    ));
    assertions.push(Assertion::new(
        "the token lifetime matches the policy and the token carries an identifier",
        claim_time(claims.as_ref(), expected),
    ));
    assertions
}

/// The three segment texts and their decoded bytes.
///
/// # Security Invariant
///
/// Every text is a slice of the received token, and every byte vector is the
/// canonically decoded form of one segment, so the signing input uses the exact
/// bytes that the peer sent.
struct Segments<'a> {
    /// The header segment as it arrived.
    header: &'a str,
    /// The payload segment as it arrived.
    payload: &'a str,
    /// The decoded header bytes.
    header_bytes: Vec<u8>,
    /// The decoded payload bytes.
    payload_bytes: Vec<u8>,
    /// The decoded signature bytes.
    signature_bytes: Vec<u8>,
}

/// Splits one compact token and decodes its three segments.
///
/// # Security Invariant
///
/// The token and each segment are bounded, and each segment must decode and
/// re-encode to the same text so one byte string has one accepted spelling.
/// This function scans linearly with no backtracking.
///
/// # Error Conditions
///
/// Returns [`Failure`] with [`TOKEN_FORM`] when the token is empty, exceeds
/// [`MAX_TOKEN_BYTES`], does not contain exactly three segments, or carries an
/// empty, oversized, or non-canonical base64url segment.
fn split(compact: &str) -> Result<Segments<'_>, Failure> {
    if compact.is_empty() || compact.len() > MAX_TOKEN_BYTES {
        return Err(Failure::new(
            TOKEN_FORM,
            "the token is empty or longer than the reader accepts",
        ));
    }
    let mut parts = compact.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Failure::new(
            TOKEN_FORM,
            "the token does not carry exactly three segments",
        ));
    };
    Ok(Segments {
        header,
        payload,
        header_bytes: decode(header)?,
        payload_bytes: decode(payload)?,
        signature_bytes: decode(signature)?,
    })
}

/// Decodes one segment and refuses a non-canonical spelling.
///
/// # Security Invariant
///
/// The decoder uses unpadded base64url and verifies that re-encoding matches
/// the received text, so padded values and values with nonzero trailing bits
/// are refused. The length bound runs before decoding.
///
/// # Error Conditions
///
/// Returns [`Failure`] with [`TOKEN_FORM`] when the segment is empty, exceeds
/// [`MAX_SEGMENT_BYTES`], is not unpadded base64url, or is not the canonical
/// spelling of its bytes.
fn decode(segment: &str) -> Result<Vec<u8>, Failure> {
    if segment.is_empty() || segment.len() > MAX_SEGMENT_BYTES {
        return Err(Failure::new(
            TOKEN_FORM,
            "a segment is empty or longer than the reader accepts",
        ));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| Failure::new(TOKEN_FORM, "a segment is not unpadded base64url"))?;
    if URL_SAFE_NO_PAD.encode(&bytes) != segment {
        return Err(Failure::new(
            TOKEN_FORM,
            "a segment is not the canonical spelling of its bytes",
        ));
    }
    Ok(bytes)
}

/// Parses one JSON object while refusing duplicate keys at every nesting level.
///
/// # Security Invariant
///
/// Duplicate JSON object keys allow parser differentials where one verifier
/// reads the first value and another reads the last value. This function
/// validates JSON syntax first, scans every object recursively with a strict
/// depth bound, decodes each key string through `serde_json` so Unicode escapes
/// cannot bypass uniqueness, and refuses any duplicate key.
fn parse_unique_object(
    bytes: &[u8],
    rule: &'static str,
    label: &str,
) -> Result<Map<String, Value>, Failure> {
    let Value::Object(object) = serde_json::from_slice::<Value>(bytes)
        .map_err(|_| Failure::new(rule, format!("the {label} is not valid JSON")))?
    else {
        return Err(Failure::new(
            rule,
            format!("the {label} is not a JSON object"),
        ));
    };
    match reject_duplicate_keys(bytes) {
        Ok(()) => Ok(object),
        Err(DuplicateKeyError::Duplicate) => Err(Failure::new(
            rule,
            format!("the {label} carries a duplicate JSON key"),
        )),
        Err(DuplicateKeyError::Invalid) => Err(Failure::new(
            rule,
            format!("the {label} exceeds the JSON parser bounds"),
        )),
    }
}

/// Why the duplicate-key scanner refused a JSON document.
enum DuplicateKeyError {
    /// Two members of the same JSON object decoded to identical key strings.
    Duplicate,
    /// The JSON structure exceeded the nesting bound or failed syntax checks.
    Invalid,
}

/// Scans a valid JSON byte slice and rejects any object with duplicate keys.
fn reject_duplicate_keys(bytes: &[u8]) -> Result<(), DuplicateKeyError> {
    let mut scanner = JsonKeyScanner { bytes, pos: 0 };
    scanner.scan_value(0)?;
    scanner.skip_whitespace();
    if scanner.pos == bytes.len() {
        Ok(())
    } else {
        Err(DuplicateKeyError::Invalid)
    }
}

/// Linear RFC 8259 scanner that verifies key uniqueness across all JSON objects.
struct JsonKeyScanner<'a> {
    /// The JSON bytes under inspection.
    bytes: &'a [u8],
    /// The current byte offset in `bytes`.
    pos: usize,
}

impl<'a> JsonKeyScanner<'a> {
    /// Advances past RFC 8259 insignificant whitespace.
    fn skip_whitespace(&mut self) {
        while let Some(&byte) = self.bytes.get(self.pos) {
            if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    /// Scans one JSON value within the maximum nesting depth.
    fn scan_value(&mut self, depth: usize) -> Result<(), DuplicateKeyError> {
        if depth > MAX_JSON_DEPTH {
            return Err(DuplicateKeyError::Invalid);
        }
        self.skip_whitespace();
        match self.bytes.get(self.pos).copied() {
            Some(b'{') => self.scan_object(depth + 1),
            Some(b'[') => self.scan_array(depth + 1),
            Some(b'"') => self.scan_string_slice().map(|_| ()),
            Some(_) => self.scan_primitive(),
            None => Err(DuplicateKeyError::Invalid),
        }
    }

    /// Scans one JSON object and rejects duplicate decoded member names.
    fn scan_object(&mut self, depth: usize) -> Result<(), DuplicateKeyError> {
        self.pos += 1;
        self.skip_whitespace();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut seen = BTreeSet::new();
        loop {
            self.skip_whitespace();
            let raw_key = self.scan_string_slice()?;
            let key: String =
                serde_json::from_slice(raw_key).map_err(|_| DuplicateKeyError::Invalid)?;
            if !seen.insert(key) {
                return Err(DuplicateKeyError::Duplicate);
            }
            self.skip_whitespace();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(DuplicateKeyError::Invalid);
            }
            self.pos += 1;
            self.scan_value(depth)?;
            self.skip_whitespace();
            match self.bytes.get(self.pos).copied() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(DuplicateKeyError::Invalid),
            }
        }
    }

    /// Scans one JSON array recursively.
    fn scan_array(&mut self, depth: usize) -> Result<(), DuplicateKeyError> {
        self.pos += 1;
        self.skip_whitespace();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.scan_value(depth)?;
            self.skip_whitespace();
            match self.bytes.get(self.pos).copied() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(DuplicateKeyError::Invalid),
            }
        }
    }

    /// Scans one JSON string literal and returns its slice including quotes.
    fn scan_string_slice(&mut self) -> Result<&'a [u8], DuplicateKeyError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(DuplicateKeyError::Invalid);
        }
        let start = self.pos;
        self.pos += 1;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'\\' => {
                    self.pos += 2;
                    if self.pos > self.bytes.len() {
                        return Err(DuplicateKeyError::Invalid);
                    }
                }
                b'"' => {
                    let end = self.pos;
                    self.pos += 1;
                    return Ok(&self.bytes[start..=end]);
                }
                _ => self.pos += 1,
            }
        }
        Err(DuplicateKeyError::Invalid)
    }

    /// Advances past a JSON primitive (`true`, `false`, `null`, or number).
    fn scan_primitive(&mut self) -> Result<(), DuplicateKeyError> {
        let start = self.pos;
        while let Some(&byte) = self.bytes.get(self.pos) {
            if matches!(byte, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            Err(DuplicateKeyError::Invalid)
        } else {
            Ok(())
        }
    }
}

/// Reports a header that does not claim a supported asymmetric algorithm, or
/// that carries an unsupported extension or embedded key parameter.
///
/// # Security Invariant
///
/// The algorithm must equal `ES256`, `Ed25519`, `ES384`, `ML-DSA-44`,
/// `ML-DSA-65`, or `ML-DSA-87` byte for byte, so `none`, `HS256`, deprecated
/// polymorphic `EdDSA`, and case variants are refused. Critical extensions
/// (`crit`), RFC 7797 unencoded payloads (`b64`), and embedded key headers
/// (`jwk`, `jku`, `x5u`, `x5c`) are refused so an attacker cannot supply a
/// verification key or alter signing input rules.
fn header_algorithm(header: Result<&Map<String, Value>, &Failure>) -> Vec<Failure> {
    let header = match header {
        Ok(header) => header,
        Err(failure) => return vec![failure.clone()],
    };
    let mut failures = Vec::new();
    match header.get("alg").and_then(Value::as_str) {
        Some(value) if TokenAlgorithm::parse(value).is_some() => {}
        Some(_) => failures.push(Failure::new(
            TOKEN_ALG,
            "the alg member is not a supported asymmetric algorithm",
        )),
        None => failures.push(Failure::new(
            TOKEN_CLAIM_ABSENT,
            "the header carries no string alg member",
        )),
    }
    if header.contains_key("crit") {
        failures.push(Failure::new(
            TOKEN_HEADER,
            "the header carries a crit member, which names an extension",
        ));
    }
    if let Some(b64) = header.get("b64") {
        if b64 == &Value::Bool(false) {
            failures.push(Failure::new(
                TOKEN_HEADER,
                "the header carries b64 set to false, which disables payload encoding",
            ));
        } else {
            failures.push(Failure::new(
                TOKEN_HEADER,
                "the header carries an unsupported b64 member",
            ));
        }
    }
    for member in EMBEDDED_KEY_HEADERS {
        if header.contains_key(member) {
            failures.push(Failure::new(
                TOKEN_HEADER,
                format!("the header carries the embedded key member {member}"),
            ));
        }
    }
    failures
}

/// Reports a header that names another type or no usable key identifier.
///
/// # Security Invariant
///
/// The type must equal `at+jwt` and the identifier must be a non-empty string.
/// If the header failed to parse, this assertion fails explicitly instead of
/// passing.
fn header_selection(header: Result<&Map<String, Value>, &Failure>) -> Vec<Failure> {
    let header = match header {
        Ok(header) => header,
        Err(failure) => return vec![failure.clone()],
    };
    let mut failures = Vec::new();
    match header.get("typ").and_then(Value::as_str) {
        Some(TYPE) => {}
        Some(_) => failures.push(Failure::new(TOKEN_TYPE, "the typ member is not at+jwt")),
        None => failures.push(Failure::new(
            TOKEN_CLAIM_ABSENT,
            "the header carries no string typ member",
        )),
    }
    match header.get("kid").and_then(Value::as_str) {
        Some(kid) if !kid.is_empty() => {}
        Some(_) => failures.push(Failure::new(TOKEN_KID, "the kid member is empty")),
        None => failures.push(Failure::new(
            TOKEN_CLAIM_ABSENT,
            "the header carries no string kid member",
        )),
    }
    failures
}

/// Reports a signature that does not verify with the unique published key.
///
/// # Security Invariant
///
/// The signing input is the header segment, a dot, and the payload segment as
/// they arrived, and the key is the unique published entry whose `kid` the
/// header names and whose key type matches the header `alg`. If the header
/// failed to parse or carries no usable `kid` or supported `alg`, this
/// assertion fails explicitly instead of passing. The function parses the
/// payload only after signature verification fails, and only to diagnose a
/// re-encoding attack.
fn signature(
    segments: &Segments<'_>,
    header: Result<&Map<String, Value>, &Failure>,
    key_set: &Value,
) -> Vec<Failure> {
    let header = match header {
        Ok(header) => header,
        Err(failure) => return vec![failure.clone()],
    };
    let Some(algorithm) = header
        .get("alg")
        .and_then(Value::as_str)
        .and_then(TokenAlgorithm::parse)
    else {
        return vec![Failure::new(
            TOKEN_ALG,
            "the header carries no supported alg member, so the signature cannot be verified",
        )];
    };
    let Some(kid) = header
        .get("kid")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return vec![Failure::new(
            TOKEN_KID,
            "the header carries no usable kid member, so the signature cannot be verified",
        )];
    };
    let entry = match published_entry(key_set, kid) {
        KeyLookup::Found(entry) => entry,
        KeyLookup::Missing => {
            return vec![Failure::new(
                TOKEN_KID,
                "the key set publishes no key with the identifier of the token",
            )];
        }
        KeyLookup::Duplicate => {
            return vec![Failure::new(
                TOKEN_KID,
                "the key set publishes more than one key with the identifier of the token",
            )];
        }
    };
    let Some(public) = published_key(entry, algorithm) else {
        return vec![Failure::new(
            TOKEN_KEY,
            "the published entry is not a valid public key for the header algorithm",
        )];
    };
    let expected_sig_len = algorithm.signature_len();
    if segments.signature_bytes.len() != expected_sig_len {
        return vec![Failure::new(
            TOKEN_SIGNATURE,
            format!("the signature segment does not decode to {expected_sig_len} bytes"),
        )];
    }
    let mut input = Vec::with_capacity(segments.header.len() + segments.payload.len() + 1);
    input.extend_from_slice(segments.header.as_bytes());
    input.push(b'.');
    input.extend_from_slice(segments.payload.as_bytes());
    if public.verify(&input, &segments.signature_bytes) {
        return Vec::new();
    }
    if let Some(canonical) = re_encoded_input(segments)
        && public.verify(canonical.as_bytes(), &segments.signature_bytes)
    {
        return vec![Failure::new(
            TOKEN_PAYLOAD_ENCODING,
            "the payload is a re-encoding of the parsed form, so the signature covers bytes that the server did not send",
        )];
    }
    vec![Failure::new(
        TOKEN_SIGNATURE,
        "the signature does not verify over the received segments",
    )]
}

/// A validated public verification key rebuilt from a published JWK entry.
enum PublishedKey {
    /// P-256 (`ES256`) public key rebuilt from published affine coordinates.
    Es256(Es256PublicKey),
    /// `Ed25519` public key rebuilt from published compressed Edwards bytes.
    Ed25519(Ed25519PublicKey),
    /// P-384 (`ES384`) public key rebuilt from published affine coordinates.
    Es384(Es384PublicKey),
    /// FIPS 204 `ML-DSA` public key rebuilt from an RFC 9964 `AKP` entry.
    MlDsa(MlDsaPublicKey),
}

impl PublishedKey {
    /// Verifies `signature` over `input` using the algorithm-bound public key.
    fn verify(&self, input: &[u8], signature: &[u8]) -> bool {
        match self {
            PublishedKey::Es256(key) => {
                let Ok(sig) = <[u8; SIGNATURE_BYTES]>::try_from(signature) else {
                    return false;
                };
                key.verify(input, &sig)
            }
            PublishedKey::Ed25519(key) => {
                let Ok(sig) = <[u8; SIGNATURE_BYTES]>::try_from(signature) else {
                    return false;
                };
                key.verify(input, &sig)
            }
            PublishedKey::Es384(key) => {
                let Ok(sig) = <[u8; ES384_SIGNATURE_LENGTH]>::try_from(signature) else {
                    return false;
                };
                key.verify(input, &sig)
            }
            PublishedKey::MlDsa(key) => key.verify(input, signature),
        }
    }
}

/// The result of looking up one key identifier in a published key set.
enum KeyLookup<'a> {
    /// Exactly one entry in `keys` carries the requested `kid`.
    Found(&'a Map<String, Value>),
    /// No entry in `keys` carries the requested `kid`, or `keys` is absent.
    Missing,
    /// Two or more entries in `keys` carry the same `kid`.
    Duplicate,
}

/// Returns the unique published key entry that carries `kid`.
///
/// # Security Invariant
///
/// Every entry in `keys` is scanned so duplicate `kid` values are detected and
/// refused rather than allowing the first matching entry to mask an ambiguous
/// key set.
fn published_entry<'a>(key_set: &'a Value, kid: &str) -> KeyLookup<'a> {
    let Some(entries) = key_set.get("keys").and_then(Value::as_array) else {
        return KeyLookup::Missing;
    };
    let mut seen_kids = BTreeSet::new();
    let mut matched = None;
    for entry in entries.iter().filter_map(Value::as_object) {
        if let Some(entry_kid) = entry.get("kid").and_then(Value::as_str) {
            if !seen_kids.insert(entry_kid) {
                return KeyLookup::Duplicate;
            }
            if entry_kid == kid {
                matched = Some(entry);
            }
        }
    }
    match matched {
        Some(entry) => KeyLookup::Found(entry),
        None => KeyLookup::Missing,
    }
}

/// Decodes one canonical unpadded fixed-length base64url JWK member.
fn decode_jwk_bytes<const N: usize>(entry: &Map<String, Value>, member: &str) -> Option<[u8; N]> {
    let value = entry.get(member)?.as_str()?;
    let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
    if bytes.len() != N || URL_SAFE_NO_PAD.encode(&bytes) != value {
        return None;
    }
    <[u8; N]>::try_from(bytes.as_slice()).ok()
}

/// Decodes one canonical unpadded exact-length base64url JWK member.
fn decode_jwk_vec_exact(
    entry: &Map<String, Value>,
    member: &str,
    expected_len: usize,
) -> Option<Vec<u8>> {
    let value = entry.get(member)?.as_str()?;
    let expected_encoded = (expected_len / 3) * 4
        + match expected_len % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        };
    if value.len() != expected_encoded {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
    if bytes.len() != expected_len || URL_SAFE_NO_PAD.encode(&bytes) != value {
        return None;
    }
    Some(bytes)
}

/// Rebuilds one public key from a validated JWK entry matching `algorithm`.
///
/// # Security Invariant
///
/// Every entry must carry no private JWK member from [`PRIVATE_JWK_MEMBERS`],
/// must permit verification if `key_ops` is present, and any optional `alg`
/// member on the JWK must match `algorithm`. For `ES256` and `ES384`, the
/// entry must declare `kty == "EC"` with matching `crv` (`P-256` or `P-384`),
/// encode `x` and `y` as canonical unpadded base64url strings of 32 or 48
/// bytes each, and decode to a point on the curve. For `Ed25519`, the entry
/// must declare `kty == "OKP"` and `crv == "Ed25519"`, carry no `y` member,
/// encode `x` as a canonical unpadded base64url string of 32 bytes, and decode
/// to a valid non-weak Ed25519 public key. For `ML-DSA-44`, `ML-DSA-65`, and
/// `ML-DSA-87`, the entry must declare RFC 9964 `kty == "AKP"` and matching
/// `alg`, carry no `crv`, `x`, or `y` members, and encode `pub` as a canonical
/// unpadded base64url string of the exact variant public key length.
fn published_key(entry: &Map<String, Value>, algorithm: TokenAlgorithm) -> Option<PublishedKey> {
    if PRIVATE_JWK_MEMBERS
        .iter()
        .any(|member| entry.contains_key(*member))
    {
        return None;
    }
    if let Some(key_ops) = entry.get("key_ops") {
        let items = key_ops.as_array()?;
        if items.len() != 1 || items[0].as_str() != Some("verify") {
            return None;
        }
    }
    match algorithm {
        TokenAlgorithm::Es256 => {
            if entry.get("kty").and_then(Value::as_str) != Some("EC") {
                return None;
            }
            if entry.get("crv").and_then(Value::as_str) != Some("P-256") {
                return None;
            }
            if let Some(jwk_alg) = entry.get("alg")
                && jwk_alg.as_str() != Some("ES256")
            {
                return None;
            }
            let x = decode_jwk_bytes::<COORDINATE_BYTES>(entry, "x")?;
            let y = decode_jwk_bytes::<COORDINATE_BYTES>(entry, "y")?;
            let mut point = [0_u8; 65];
            point[0] = 0x04;
            point[1..1 + COORDINATE_BYTES].copy_from_slice(&x);
            point[1 + COORDINATE_BYTES..].copy_from_slice(&y);
            Es256PublicKey::from_sec1_uncompressed(&point)
                .ok()
                .map(PublishedKey::Es256)
        }
        TokenAlgorithm::Ed25519 => {
            if entry.get("kty").and_then(Value::as_str) != Some("OKP") {
                return None;
            }
            if entry.get("crv").and_then(Value::as_str) != Some("Ed25519") {
                return None;
            }
            if let Some(jwk_alg) = entry.get("alg")
                && jwk_alg.as_str() != Some("Ed25519")
            {
                return None;
            }
            if entry.contains_key("y") {
                return None;
            }
            let x = decode_jwk_bytes::<ED25519_KEY_LENGTH>(entry, "x")?;
            Ed25519PublicKey::from_bytes(&x)
                .ok()
                .map(PublishedKey::Ed25519)
        }
        TokenAlgorithm::Es384 => {
            if entry.get("kty").and_then(Value::as_str) != Some("EC") {
                return None;
            }
            if entry.get("crv").and_then(Value::as_str) != Some("P-384") {
                return None;
            }
            if let Some(jwk_alg) = entry.get("alg")
                && jwk_alg.as_str() != Some("ES384")
            {
                return None;
            }
            let x = decode_jwk_bytes::<ES384_COORDINATE_LENGTH>(entry, "x")?;
            let y = decode_jwk_bytes::<ES384_COORDINATE_LENGTH>(entry, "y")?;
            let mut point = [0_u8; 97];
            point[0] = 0x04;
            point[1..1 + ES384_COORDINATE_LENGTH].copy_from_slice(&x);
            point[1 + ES384_COORDINATE_LENGTH..].copy_from_slice(&y);
            Es384PublicKey::from_sec1_uncompressed(&point)
                .ok()
                .map(PublishedKey::Es384)
        }
        TokenAlgorithm::MlDsa44 | TokenAlgorithm::MlDsa65 | TokenAlgorithm::MlDsa87 => {
            let variant = match algorithm {
                TokenAlgorithm::MlDsa44 => MlDsaVariant::MlDsa44,
                TokenAlgorithm::MlDsa65 => MlDsaVariant::MlDsa65,
                TokenAlgorithm::MlDsa87 => MlDsaVariant::MlDsa87,
                _ => return None,
            };
            if entry.get("kty").and_then(Value::as_str) != Some("AKP") {
                return None;
            }
            if entry.get("alg").and_then(Value::as_str) != Some(variant.jose_name()) {
                return None;
            }
            if entry.contains_key("crv") || entry.contains_key("x") || entry.contains_key("y") {
                return None;
            }
            let raw_pub = decode_jwk_vec_exact(entry, "pub", variant.public_key_length())?;
            MlDsaPublicKey::from_bytes(variant, &raw_pub)
                .ok()
                .map(PublishedKey::MlDsa)
        }
    }
}

/// Returns the signing input that a parser-and-serializer would rebuild when it
/// differs from the received payload.
///
/// # Security Invariant
///
/// This value describes a refusal and is never an accepted input. It runs only
/// after signature verification fails over the received bytes, and it returns
/// `Some` only when canonical serialization differs from the payload that
/// arrived.
fn re_encoded_input(segments: &Segments<'_>) -> Option<String> {
    let value = serde_json::from_slice::<Value>(&segments.payload_bytes).ok()?;
    let canonical = serde_json::to_vec(&value).ok()?;
    if canonical == segments.payload_bytes {
        return None;
    }
    let encoded = URL_SAFE_NO_PAD.encode(&canonical);
    Some(format!("{}.{encoded}", segments.header))
}

/// Reports issuer and audience claims that differ from the expected values.
///
/// # Security Invariant
///
/// The issuer is compared byte for byte, and the audience is compared as a set
/// of strings that must equal the registered set, so a token for another
/// deployment or another resource is refused.
fn claim_identity(
    claims: Result<&Map<String, Value>, &Failure>,
    expected: &Expected<'_>,
) -> Vec<Failure> {
    let claims = match claims {
        Ok(claims) => claims,
        Err(failure) => return vec![failure.clone()],
    };
    let mut failures = Vec::new();
    match claims.get("iss") {
        None => failures.push(Failure::new(TOKEN_CLAIM_ABSENT, "the iss claim is absent")),
        Some(Value::String(value)) if value == expected.issuer => {}
        Some(Value::String(_)) => failures.push(Failure::new(
            TOKEN_ISSUER,
            "the iss claim differs from the configured issuer",
        )),
        Some(_) => failures.push(Failure::new(
            TOKEN_CLAIM_TYPE,
            "the iss claim is not a string",
        )),
    }
    let audience = claims.get("aud").map(audience_values);
    match audience {
        None => failures.push(Failure::new(TOKEN_CLAIM_ABSENT, "the aud claim is absent")),
        Some(None) => failures.push(Failure::new(
            TOKEN_CLAIM_TYPE,
            "the aud claim is neither a string nor an array of strings",
        )),
        Some(Some(values)) => {
            let mut expected_values: Vec<&str> = expected.audience.to_vec();
            expected_values.sort_unstable();
            if values != expected_values {
                failures.push(Failure::new(
                    TOKEN_AUDIENCE,
                    "the aud claim does not equal the registered audience",
                ));
            }
        }
    }
    failures
}

/// Returns the audience of a claim, sorted, or `None` when it has another shape.
///
/// # Security Invariant
///
/// A string and an array of strings are the two forms that RFC 7519 section
/// 4.1.3 defines, and any other shape is refused rather than coerced.
fn audience_values(value: &Value) -> Option<Vec<&str>> {
    let mut values: Vec<&str> = match value {
        Value::String(value) => vec![value.as_str()],
        Value::Array(items) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(item.as_str()?);
            }
            values
        }
        _ => return None,
    };
    values.sort_unstable();
    Some(values)
}

/// Reports a client, scope, or subject claim that disagrees with the expected
/// configuration.
///
/// # Security Invariant
///
/// The client identifier, scope, and optional expected subject are compared
/// byte for byte. If the payload failed to parse, this assertion fails
/// explicitly instead of passing.
fn claim_subject(
    claims: Result<&Map<String, Value>, &Failure>,
    expected: &Expected<'_>,
) -> Vec<Failure> {
    let claims = match claims {
        Ok(claims) => claims,
        Err(failure) => return vec![failure.clone()],
    };
    let mut failures = Vec::new();
    match claims.get("client_id") {
        None => failures.push(Failure::new(
            TOKEN_CLAIM_ABSENT,
            "the client_id claim is absent",
        )),
        Some(Value::String(value)) if value == expected.client_id => {}
        Some(Value::String(_)) => failures.push(Failure::new(
            TOKEN_CLIENT,
            "the client_id claim differs from the registered client",
        )),
        Some(_) => failures.push(Failure::new(
            TOKEN_CLAIM_TYPE,
            "the client_id claim is not a string",
        )),
    }
    match claims.get("scope") {
        None => failures.push(Failure::new(
            TOKEN_CLAIM_ABSENT,
            "the scope claim is absent",
        )),
        Some(Value::String(value)) if value == expected.scope => {}
        Some(Value::String(_)) => failures.push(Failure::new(
            TOKEN_SCOPE,
            "the scope claim differs from the registered scope",
        )),
        Some(_) => failures.push(Failure::new(
            TOKEN_CLAIM_TYPE,
            "the scope claim is not a string",
        )),
    }
    match claims.get("sub") {
        None => failures.push(Failure::new(TOKEN_CLAIM_ABSENT, "the sub claim is absent")),
        Some(Value::String(value)) if value.is_empty() => {
            failures.push(Failure::new(TOKEN_SUBJECT, "the sub claim is empty"));
        }
        Some(Value::String(value)) => {
            if let Some(expected_subject) = expected.subject
                && value != expected_subject
            {
                failures.push(Failure::new(
                    TOKEN_SUBJECT,
                    "the sub claim differs from the expected subject",
                ));
            }
        }
        Some(_) => failures.push(Failure::new(
            TOKEN_CLAIM_TYPE,
            "the sub claim is not a string",
        )),
    }
    failures
}

/// Reports instants that fail lifetime or freshness checks, or a missing `jti`.
///
/// # Security Invariant
///
/// Both instants must be unsigned integers, `exp` must follow `iat`, and
/// `exp - iat` must equal the configured lifetime. When `expected.now` is set,
/// `exp` must be strictly greater than `now` and `iat` must not exceed
/// `now + 60`. If the payload failed to parse, this assertion fails explicitly
/// instead of passing.
fn claim_time(
    claims: Result<&Map<String, Value>, &Failure>,
    expected: &Expected<'_>,
) -> Vec<Failure> {
    let claims = match claims {
        Ok(claims) => claims,
        Err(failure) => return vec![failure.clone()],
    };
    let mut failures = Vec::new();
    let issued = unsigned(claims, "iat", &mut failures);
    let expires = unsigned(claims, "exp", &mut failures);
    if let (Some(issued), Some(expires)) = (issued, expires) {
        if expires <= issued {
            failures.push(Failure::new(
                TOKEN_LIFETIME,
                "the exp claim does not follow the iat claim",
            ));
        } else if expires - issued != expected.lifetime_seconds {
            failures.push(Failure::new(
                TOKEN_LIFETIME,
                "the difference between exp and iat differs from the configured lifetime",
            ));
        }
    }
    if let Some(now) = expected.now {
        if let Some(expires) = expires
            && expires <= now
        {
            failures.push(Failure::new(
                TOKEN_LIFETIME,
                "the exp claim is not after the current instant",
            ));
        }
        if let Some(issued) = issued
            && issued > now.saturating_add(MAX_IAT_SKEW_SECONDS)
        {
            failures.push(Failure::new(
                TOKEN_LIFETIME,
                "the iat claim is more than 60 seconds after the current instant",
            ));
        }
    }
    match claims.get("jti") {
        None => failures.push(Failure::new(TOKEN_CLAIM_ABSENT, "the jti claim is absent")),
        Some(Value::String(value)) if value.is_empty() => {
            failures.push(Failure::new(TOKEN_JTI, "the jti claim is empty"));
        }
        Some(Value::String(_)) => {}
        Some(_) => failures.push(Failure::new(
            TOKEN_CLAIM_TYPE,
            "the jti claim is not a string",
        )),
    }
    failures
}

/// Reads one instant claim and reports a member that is absent or not an
/// unsigned integer.
///
/// # Security Invariant
///
/// A value that is not an unsigned integer is refused rather than truncated or
/// reinterpreted, so a fractional or negative instant never reaches a
/// comparison.
fn unsigned(claims: &Map<String, Value>, name: &str, failures: &mut Vec<Failure>) -> Option<u64> {
    match claims.get(name) {
        None => {
            failures.push(Failure::new(
                TOKEN_CLAIM_ABSENT,
                format!("the {name} claim is absent"),
            ));
            None
        }
        Some(value) => match value.as_u64() {
            Some(number) => Some(number),
            None => {
                failures.push(Failure::new(
                    TOKEN_CLAIM_TYPE,
                    format!("the {name} claim is not an unsigned integer"),
                ));
                None
            }
        },
    }
}
