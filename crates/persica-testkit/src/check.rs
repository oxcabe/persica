//! The discovery and key set rules, as pure functions over parsed values.
//!
//! Every rule is a comparison over a [`serde_json::Value`] and a short list of
//! expected values. No rule opens a socket, reads a clock, or reads a file, so
//! a corpus test exercises a rule with the document that carries the attack and
//! nothing else.
//!
//! # Security invariant
//!
//! A failure names a rule, a member, and a shape. It never carries a value from
//! the document, so a report cannot disclose key material and cannot repeat
//! attacker-controlled text into a terminal or a log. The presence rules report
//! an absent member, and a rule over an empty set holds trivially, so the count
//! assertions carry the requirement that a set is not empty.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo_crypto::Es256PublicKey;
use serde_json::{Map, Value};

use crate::url::Url;

/// The rule that the metadata body is not a JSON object.
pub const METADATA_FORM: &str = "metadata.form";
/// The rule that a required metadata member is absent.
pub const METADATA_MEMBER_ABSENT: &str = "metadata.member-absent";
/// The rule that a metadata member has the wrong JSON type.
pub const METADATA_MEMBER_TYPE: &str = "metadata.member-type";
/// The rule that the published issuer differs from the requested issuer.
pub const METADATA_ISSUER_MISMATCH: &str = "metadata.issuer-mismatch";
/// The rule that the issuer is relative or carries a query or a fragment.
pub const METADATA_ISSUER_FORM: &str = "metadata.issuer-form";
/// The rule that the issuer does not use `https`.
pub const METADATA_ISSUER_SCHEME: &str = "metadata.issuer-scheme";
/// The rule that an endpoint URL is relative or carries a fragment.
pub const METADATA_ENDPOINT_FORM: &str = "metadata.endpoint-form";
/// The rule that an endpoint URL names another origin than the issuer.
pub const METADATA_ENDPOINT_ORIGIN: &str = "metadata.endpoint-origin";
/// The rule that an advertised endpoint answered no defined status.
pub const METADATA_ENDPOINT_UNDEFINED: &str = "metadata.endpoint-undefined";
/// The rule that the two well-known paths answered different bytes.
pub const METADATA_WELL_KNOWN_MISMATCH: &str = "metadata.well-known-mismatch";
/// The rule that the key set body is not a JSON object with a `keys` array.
pub const JWKS_FORM: &str = "jwks.form";
/// The rule that the key set publishes a number of keys other than one.
pub const JWKS_KEY_COUNT: &str = "jwks.key-count";
/// The rule that a key entry is missing a required member.
pub const JWKS_MEMBER_ABSENT: &str = "jwks.member-absent";
/// The rule that a key entry carries a member that the projection does not publish.
pub const JWKS_MEMBER_UNEXPECTED: &str = "jwks.member-unexpected";
/// The rule that a key member has the wrong JSON type.
pub const JWKS_MEMBER_TYPE: &str = "jwks.member-type";
/// The rule that a key member carries a value that the rule refuses.
pub const JWKS_MEMBER_VALUE: &str = "jwks.member-value";
/// The rule that a coordinate is not unpadded base64url for 32 bytes.
pub const JWKS_COORDINATE: &str = "jwks.coordinate";
/// The rule that a key entry carries a private member.
pub const JWKS_PRIVATE_MEMBER: &str = "jwks.private-member";
/// The rule that a fetched document answered no status 200.
pub const DOCUMENT_STATUS: &str = "document.status";
/// The rule that a fetched document carries no JSON media type.
pub const DOCUMENT_CONTENT_TYPE: &str = "document.content-type";
/// The rule that a fetched document could not be read.
pub const DOCUMENT_UNREACHABLE: &str = "document.unreachable";
/// The rule that a fetched document is not JSON.
pub const DOCUMENT_JSON: &str = "document.json";

/// The members that RFC 8414 section 2 and OpenID Connect Discovery section 3
/// require, in the order that the two documents state them.
const REQUIRED_MEMBERS: [&str; 7] = [
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "response_types_supported",
    "subject_types_supported",
    "id_token_signing_alg_values_supported",
];

/// The metadata members that carry one absolute URL.
const URL_MEMBERS: [&str; 9] = [
    "issuer",
    "authorization_endpoint",
    "pushed_authorization_request_endpoint",
    "token_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "userinfo_endpoint",
    "end_session_endpoint",
    "jwks_uri",
];

/// The metadata members that carry a non-empty array of strings.
const LIST_MEMBERS: [&str; 16] = [
    "response_types_supported",
    "response_modes_supported",
    "grant_types_supported",
    "token_endpoint_auth_methods_supported",
    "token_endpoint_auth_signing_alg_values_supported",
    "revocation_endpoint_auth_methods_supported",
    "revocation_endpoint_auth_signing_alg_values_supported",
    "introspection_endpoint_auth_methods_supported",
    "introspection_endpoint_auth_signing_alg_values_supported",
    "dpop_signing_alg_values_supported",
    "code_challenge_methods_supported",
    "scopes_supported",
    "claims_supported",
    "acr_values_supported",
    "subject_types_supported",
    "id_token_signing_alg_values_supported",
];

/// The metadata members that carry a JSON boolean when present.
const BOOLEAN_MEMBERS: [&str; 2] = [
    "require_pushed_authorization_requests",
    "authorization_response_iss_parameter_supported",
];

/// The metadata members that carry an endpoint URL.
const ENDPOINT_MEMBERS: [&str; 8] = [
    "authorization_endpoint",
    "pushed_authorization_request_endpoint",
    "token_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "userinfo_endpoint",
    "end_session_endpoint",
    "jwks_uri",
];

/// The members that one public signing key publishes.
const KEY_MEMBERS: [&str; 7] = ["kty", "crv", "x", "y", "use", "alg", "kid"];

/// The members that disclose a private key or a symmetric secret.
use carozo::PRIVATE_JWK_MEMBERS as PRIVATE_MEMBERS;

/// The length of one coordinate of a P-256 point, in bytes.
const COORDINATE_BYTES: usize = 32;

/// One rule that a document broke.
///
/// # Security invariant
///
/// The rule is one of the constants of this module, and the detail names a
/// member and a shape. Neither field carries a value from the document, so a
/// report discloses no key material and repeats no received text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The rule that the document broke.
    rule: &'static str,
    /// The member and the shape that the rule found.
    detail: String,
}

impl Failure {
    /// Builds one failure.
    ///
    /// # Security invariant
    ///
    /// The detail must name a member and a shape and must not interpolate a
    /// document value, so a report discloses no key material and repeats no
    /// received text.
    #[must_use]
    pub fn new(rule: &'static str, detail: impl Into<String>) -> Failure {
        Failure {
            rule,
            detail: detail.into(),
        }
    }

    /// Returns the rule that the document broke.
    ///
    /// # Security invariant
    ///
    /// The value is one of the constants of this module, so a report can switch
    /// on it without parsing a message.
    #[must_use]
    pub fn rule(&self) -> &'static str {
        self.rule
    }

    /// Returns the member and the shape that the rule found.
    ///
    /// # Security invariant
    ///
    /// The value carries no document value, so a report cannot disclose a
    /// secret or echo received text.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// One assertion and the failures that it found.
///
/// An assertion groups the failures of one rule or of a small set of related
/// rules, so a checker can print one line per assertion and every failure.
///
/// # Security invariant
///
/// A description is a fixed sentence with no document value, and every failure
/// follows the [`Failure`] rule, so a report carries no received text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assertion {
    /// The assertion in one fixed sentence.
    description: &'static str,
    /// The failures that the assertion found.
    failures: Vec<Failure>,
}

impl Assertion {
    /// Builds one assertion from its description and its failures.
    ///
    /// # Security invariant
    ///
    /// The description is a fixed sentence, so a report carries no received
    /// text.
    pub(crate) fn new(description: &'static str, failures: Vec<Failure>) -> Assertion {
        Assertion {
            description,
            failures,
        }
    }

    /// Returns the assertion in one fixed sentence.
    ///
    /// # Security invariant
    ///
    /// The value carries no document value.
    #[must_use]
    pub fn description(&self) -> &'static str {
        self.description
    }

    /// Returns the failures that the assertion found.
    ///
    /// # Security invariant
    ///
    /// Every failure carries a rule name and a shape, so a report discloses no
    /// document value.
    #[must_use]
    pub fn failures(&self) -> &[Failure] {
        &self.failures
    }

    /// Reports whether the assertion found no failure.
    ///
    /// # Security invariant
    ///
    /// The value is true only when the assertion holds, because every rule
    /// reports its own failure and no rule reports a pass on behalf of another.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Checks a discovery document against the metadata rules.
///
/// The rules are the required members of RFC 8414 section 2 and OpenID Connect
/// Discovery section 3, the JSON type of each member, the form of the issuer,
/// and the origin of each endpoint URL.
///
/// # Security invariant
///
/// The issuer that the caller requested must equal the published issuer, so a
/// document that another origin published fails the mix-up check of RFC 8414
/// section 3.3. An endpoint URL must carry the origin of the issuer, so the
/// document cannot direct a client to a host that the operator did not choose.
#[must_use]
pub fn check_metadata(document: &Value, issuer: &str) -> Vec<Failure> {
    metadata_assertions(document, issuer)
        .into_iter()
        .flat_map(|assertion| assertion.failures)
        .collect()
}

/// States every metadata assertion that a document must satisfy.
///
/// # Security invariant
///
/// Each assertion reports its own failures, and the caller prints one line per
/// assertion. No assertion passes on behalf of another, so a report cannot
/// claim a rule that did not run.
#[must_use]
pub fn metadata_assertions(document: &Value, issuer: &str) -> Vec<Assertion> {
    let Value::Object(object) = document else {
        return vec![Assertion::new(
            "the metadata body is a JSON object",
            vec![Failure::new(METADATA_FORM, "the body is not a JSON object")],
        )];
    };
    vec![
        Assertion::new(
            "the metadata carries every required member",
            required_members(object),
        ),
        Assertion::new(
            "every metadata member carries its expected JSON type",
            member_types(object),
        ),
        Assertion::new(
            "the published issuer equals the requested issuer",
            issuer_matches(object, issuer),
        ),
        Assertion::new(
            "the issuer is absolute and carries no query and no fragment",
            issuer_form(object),
        ),
        Assertion::new("the issuer uses https", issuer_scheme(object)),
        Assertion::new(
            "each endpoint URL is absolute and carries no fragment",
            endpoint_forms(object),
        ),
        Assertion::new(
            "each endpoint URL carries the scheme and authority of the issuer",
            endpoint_origins(object, issuer),
        ),
    ]
}

/// Checks a key set against the rules for one published signing key.
///
/// The algorithms are the values of `id_token_signing_alg_values_supported` in
/// the metadata document, so a key whose `alg` is absent from that list fails.
///
/// # Security invariant
///
/// The key set must publish exactly one key, and that key must carry the seven
/// public members and none of the private members. A set that carries a private
/// member discloses signing capability, so it fails even when every public
/// member is correct.
#[must_use]
pub fn check_key_set(set: &Value, algorithms: &[&str]) -> Vec<Failure> {
    key_set_assertions(set, algorithms)
        .into_iter()
        .flat_map(|assertion| assertion.failures)
        .collect()
}

/// States every key set assertion that a set must satisfy.
///
/// # Security invariant
///
/// Each assertion reports its own failures, so a checker can print one line per
/// assertion and name every member that failed.
#[must_use]
pub fn key_set_assertions(set: &Value, algorithms: &[&str]) -> Vec<Assertion> {
    let Value::Object(object) = set else {
        return vec![Assertion::new(
            "the key set body is a JSON object with a keys array",
            vec![Failure::new(JWKS_FORM, "the body is not a JSON object")],
        )];
    };
    let member = object.get("keys");
    let keys = match member {
        Some(Value::Array(keys)) => Some(keys.as_slice()),
        Some(_) | None => None,
    };
    let entries = keys.map_or_else(Vec::new, |keys| {
        keys.iter()
            .enumerate()
            .filter_map(|(index, key)| key.as_object().map(|object| (index, object)))
            .collect::<Vec<_>>()
    });
    vec![
        Assertion::new(
            "the key set body is a JSON object with a keys array",
            keys_form(member),
        ),
        Assertion::new("the key set publishes exactly one key", key_count(keys)),
        Assertion::new(
            "every published key carries every required member, no member of another type, and no other member",
            key_members(&entries, keys),
        ),
        Assertion::new(
            "every published key carries the published type, curve, use, algorithm, and identifier",
            key_values(&entries, algorithms),
        ),
        Assertion::new(
            "every published key carries valid unpadded base64url coordinates on the P-256 curve",
            key_coordinates(&entries),
        ),
        Assertion::new(
            "no published key carries a private member",
            key_privacy(&entries),
        ),
    ]
}

/// Reports the required metadata members that are absent.
///
/// # Security invariant
///
/// The value names only members, so a report discloses no received text.
fn required_members(object: &Map<String, Value>) -> Vec<Failure> {
    let mut failures = Vec::new();
    for member in REQUIRED_MEMBERS {
        if !object.contains_key(member) {
            failures.push(Failure::new(
                METADATA_MEMBER_ABSENT,
                format!("{member} is absent"),
            ));
        }
    }
    failures
}

/// Reports the metadata members whose JSON type is wrong.
///
/// # Security invariant
///
/// A URL member must be a string and a list member must be a non-empty array of
/// strings, so a client that reads the document with a typed parser never meets
/// a member of another shape.
fn member_types(object: &Map<String, Value>) -> Vec<Failure> {
    let mut failures = Vec::new();
    for member in URL_MEMBERS {
        if let Some(value) = object.get(member)
            && !value.is_string()
        {
            failures.push(Failure::new(
                METADATA_MEMBER_TYPE,
                format!("{member} is not a JSON string"),
            ));
        }
    }
    for member in LIST_MEMBERS {
        let Some(value) = object.get(member) else {
            continue;
        };
        match value {
            Value::Array(items) if items.is_empty() => failures.push(Failure::new(
                METADATA_MEMBER_TYPE,
                format!("{member} is an empty array"),
            )),
            Value::Array(items) => {
                if items.iter().any(|item| !item.is_string()) {
                    failures.push(Failure::new(
                        METADATA_MEMBER_TYPE,
                        format!("{member} holds an entry that is not a JSON string"),
                    ));
                }
            }
            _ => failures.push(Failure::new(
                METADATA_MEMBER_TYPE,
                format!("{member} is not a JSON array"),
            )),
        }
    }
    for member in BOOLEAN_MEMBERS {
        if let Some(value) = object.get(member)
            && !value.is_boolean()
        {
            failures.push(Failure::new(
                METADATA_MEMBER_TYPE,
                format!("{member} is not a JSON boolean"),
            ));
        }
    }
    failures
}

/// Reports a published issuer that differs from the requested issuer.
///
/// # Security invariant
///
/// The comparison is byte for byte, which is the comparison that RFC 8414
/// section 3.3 requires, so a document that another origin published fails.
fn issuer_matches(object: &Map<String, Value>, issuer: &str) -> Vec<Failure> {
    let Some(value) = object.get("issuer").and_then(Value::as_str) else {
        return Vec::new();
    };
    if value == issuer {
        return Vec::new();
    }
    vec![Failure::new(
        METADATA_ISSUER_MISMATCH,
        "the issuer member does not equal the issuer that the check requested",
    )]
}

/// Reports an issuer that is not absolute or that carries a query or a
/// fragment.
///
/// # Security invariant
///
/// RFC 8414 section 2 requires an absolute issuer with no query and no
/// fragment, and a query or a fragment would make the well-known construction
/// ambiguous, so either one fails.
fn issuer_form(object: &Map<String, Value>) -> Vec<Failure> {
    let Some(value) = object.get("issuer").and_then(Value::as_str) else {
        return Vec::new();
    };
    let mut failures = Vec::new();
    match Url::parse(value) {
        None => failures.push(Failure::new(
            METADATA_ISSUER_FORM,
            "the issuer is not an absolute URL",
        )),
        Some(url) => {
            if url.has_query() {
                failures.push(Failure::new(
                    METADATA_ISSUER_FORM,
                    "the issuer carries a query",
                ));
            }
            if url.has_fragment() {
                failures.push(Failure::new(
                    METADATA_ISSUER_FORM,
                    "the issuer carries a fragment",
                ));
            }
        }
    }
    failures
}

/// Reports an issuer that does not use `https`.
///
/// # Security invariant
///
/// The issuer must use `https`, because the process serves no cleartext
/// transport and a cleartext issuer lets a network peer substitute the
/// document. Every host carries the same rule, so a loopback host grants no
/// exception and the check accepts exactly the scheme that `carozo::Issuer`
/// accepts.
fn issuer_scheme(object: &Map<String, Value>) -> Vec<Failure> {
    let Some(value) = object.get("issuer").and_then(Value::as_str) else {
        return Vec::new();
    };
    let Some(url) = Url::parse(value) else {
        return Vec::new();
    };
    if url.scheme().eq_ignore_ascii_case("https") {
        return Vec::new();
    }
    vec![Failure::new(
        METADATA_ISSUER_SCHEME,
        "the issuer does not use https",
    )]
}

/// Reports endpoint URLs that are not absolute or that carry a fragment.
///
/// # Security invariant
///
/// A fragment in an endpoint URL is never sent to the server, so a client that
/// followed the document would call a different resource than the one the
/// document names. The rule refuses that form rather than ignoring the
/// fragment.
fn endpoint_forms(object: &Map<String, Value>) -> Vec<Failure> {
    let mut failures = Vec::new();
    for member in ENDPOINT_MEMBERS {
        let Some(value) = object.get(member).and_then(Value::as_str) else {
            continue;
        };
        match Url::parse(value) {
            None => failures.push(Failure::new(
                METADATA_ENDPOINT_FORM,
                format!("{member} is not an absolute URL"),
            )),
            Some(url) => {
                if url.has_fragment() {
                    failures.push(Failure::new(
                        METADATA_ENDPOINT_FORM,
                        format!("{member} carries a fragment"),
                    ));
                }
            }
        }
    }
    failures
}

/// Reports endpoint URLs that name another origin than the requested issuer.
///
/// # Security Invariant
///
/// The comparison uses the normalized origin of the requested `issuer`
/// parameter directly and never trusts the `issuer` member inside the document.
/// An endpoint on another host, another port, or another scheme fails, so a
/// substituted document cannot direct a client to an unauthorized origin.
fn endpoint_origins(object: &Map<String, Value>, issuer: &str) -> Vec<Failure> {
    let Some(reference) = Url::parse(issuer) else {
        return vec![Failure::new(
            METADATA_ENDPOINT_ORIGIN,
            "the requested issuer cannot be parsed, so no endpoint origin can be compared",
        )];
    };
    let expected = reference.origin();
    let mut failures = Vec::new();
    for member in ENDPOINT_MEMBERS {
        let Some(value) = object.get(member).and_then(Value::as_str) else {
            continue;
        };
        let Some(url) = Url::parse(value) else {
            continue;
        };
        if url.origin() != expected {
            failures.push(Failure::new(
                METADATA_ENDPOINT_ORIGIN,
                format!("{member} names another origin than the issuer"),
            ));
        }
    }
    failures
}

/// Reports a key set body that is not an object with a `keys` array.
///
/// # Security invariant
///
/// The rule fails when `keys` is absent, so an empty body never passes as a set
/// that publishes no key.
fn keys_form(keys: Option<&Value>) -> Vec<Failure> {
    match keys {
        Some(Value::Array(_)) => Vec::new(),
        Some(_) => vec![Failure::new(
            JWKS_FORM,
            "the keys member is not a JSON array",
        )],
        None => vec![Failure::new(JWKS_FORM, "the keys member is absent")],
    }
}

/// Reports a key set that publishes a number of keys other than one.
///
/// # Security invariant
///
/// The single-key metadata profile publishes one signing key, so a second key
/// would make verification ambiguous and a set of zero keys would make every
/// verification fail at request time.
fn key_count(keys: Option<&[Value]>) -> Vec<Failure> {
    match keys {
        Some([_]) => Vec::new(),
        Some(keys) => vec![Failure::new(
            JWKS_KEY_COUNT,
            format!("the set publishes {} keys", keys.len()),
        )],
        None => vec![Failure::new(
            JWKS_KEY_COUNT,
            "the set carries no keys array, so it publishes no key",
        )],
    }
}

/// Reports key entries with a missing member, a member of another type, or a
/// member that the projection does not publish.
///
/// # Security invariant
///
/// The seven published members must all be strings, and any member outside the
/// seven must be a private member that another rule reports. A member that is
/// neither therefore fails here, so a widening of the projection is visible
/// rather than silent.
fn key_members(entries: &[(usize, &Map<String, Value>)], keys: Option<&[Value]>) -> Vec<Failure> {
    let mut failures = Vec::new();
    if let Some(keys) = keys {
        for (index, key) in keys.iter().enumerate() {
            if !key.is_object() {
                failures.push(Failure::new(
                    JWKS_FORM,
                    format!("key {index} is not a JSON object"),
                ));
            }
        }
    }
    for (index, object) in entries {
        for member in KEY_MEMBERS {
            match object.get(member) {
                None => failures.push(Failure::new(
                    JWKS_MEMBER_ABSENT,
                    format!("key {index} is missing the member {member}"),
                )),
                Some(value) if !value.is_string() => failures.push(Failure::new(
                    JWKS_MEMBER_TYPE,
                    format!("the member {member} of key {index} is not a JSON string"),
                )),
                Some(_) => {}
            }
        }
        for member in object.keys() {
            if PRIVATE_MEMBERS.contains(&member.as_str()) {
                continue;
            }
            if !KEY_MEMBERS.contains(&member.as_str()) {
                failures.push(Failure::new(
                    JWKS_MEMBER_UNEXPECTED,
                    format!("key {index} carries the member {member}"),
                ));
            }
        }
    }
    failures
}

/// Reports key values outside the single-key ES256 profile.
///
/// # Security invariant
///
/// The key must be an EC public key on P-256 for signature use, and its `alg`
/// must appear in `id_token_signing_alg_values_supported`, so a client that
/// reads the document and the set never meets a key that it cannot use. The
/// identifier must be non-empty and must carry a non-whitespace byte, so a
/// client can select the key.
fn key_values(entries: &[(usize, &Map<String, Value>)], algorithms: &[&str]) -> Vec<Failure> {
    let mut failures = Vec::new();
    for (index, object) in entries {
        let kty = object.get("kty").and_then(Value::as_str);
        if kty.is_some_and(|value| value != "EC") {
            failures.push(Failure::new(
                JWKS_MEMBER_VALUE,
                format!("the member kty of key {index} is not EC"),
            ));
        }
        let crv = object.get("crv").and_then(Value::as_str);
        if crv.is_some_and(|value| value != "P-256") {
            failures.push(Failure::new(
                JWKS_MEMBER_VALUE,
                format!("the member crv of key {index} is not P-256"),
            ));
        }
        let usage = object.get("use").and_then(Value::as_str);
        if usage.is_some_and(|value| value != "sig") {
            failures.push(Failure::new(
                JWKS_MEMBER_VALUE,
                format!("the member use of key {index} is not sig"),
            ));
        }
        if let Some(alg) = object.get("alg").and_then(Value::as_str)
            && !algorithms.contains(&alg)
        {
            failures.push(Failure::new(
                JWKS_MEMBER_VALUE,
                format!(
                    "the member alg of key {index} is absent from id_token_signing_alg_values_supported"
                ),
            ));
        }
        if let Some(kid) = object.get("kid").and_then(Value::as_str)
            && kid.trim().is_empty()
        {
            failures.push(Failure::new(
                JWKS_MEMBER_VALUE,
                format!("the member kid of key {index} is empty"),
            ));
        }
    }
    failures
}

/// Reports coordinates that do not decode as canonical unpadded base64url to
/// 32 bytes or that do not name a point on the P-256 curve.
///
/// # Security Invariant
///
/// The decoder uses the unpadded URL-safe alphabet with strict trailing bits
/// and verifies canonical re-encoding, so a padded value, a non-canonical
/// encoding, and a shortened coordinate all fail. When both `x` and `y` decode
/// to 32 bytes, [`Es256PublicKey::from_sec1_uncompressed`] verifies that the
/// affine pair lies on the P-256 curve, so an off-curve point fails.
fn key_coordinates(entries: &[(usize, &Map<String, Value>)]) -> Vec<Failure> {
    let mut failures = Vec::new();
    for (index, object) in entries {
        let mut decoded: [Option<[u8; COORDINATE_BYTES]>; 2] = [None, None];
        for (slot, member) in ["x", "y"].into_iter().enumerate() {
            let Some(value) = object.get(member).and_then(Value::as_str) else {
                continue;
            };
            match URL_SAFE_NO_PAD.decode(value) {
                Err(_) => failures.push(Failure::new(
                    JWKS_COORDINATE,
                    format!("the member {member} of key {index} is not unpadded base64url"),
                )),
                Ok(bytes) if bytes.len() != COORDINATE_BYTES => failures.push(Failure::new(
                    JWKS_COORDINATE,
                    format!(
                        "the member {member} of key {index} does not decode to {COORDINATE_BYTES} bytes"
                    ),
                )),
                Ok(bytes) if URL_SAFE_NO_PAD.encode(&bytes) != value => {
                    failures.push(Failure::new(
                        JWKS_COORDINATE,
                        format!(
                            "the member {member} of key {index} is not canonical unpadded base64url"
                        ),
                    ));
                }
                Ok(bytes) => {
                    let mut coordinate = [0_u8; COORDINATE_BYTES];
                    coordinate.copy_from_slice(&bytes);
                    decoded[slot] = Some(coordinate);
                }
            }
        }
        if let [Some(x), Some(y)] = decoded {
            let mut point = [0_u8; 65];
            point[0] = 0x04;
            point[1..1 + COORDINATE_BYTES].copy_from_slice(&x);
            point[1 + COORDINATE_BYTES..].copy_from_slice(&y);
            if Es256PublicKey::from_sec1_uncompressed(&point).is_err() {
                failures.push(Failure::new(
                    JWKS_COORDINATE,
                    format!(
                        "the x and y coordinates of key {index} do not name a point on the P-256 curve"
                    ),
                ));
            }
        }
    }
    failures
}

/// Reports a key entry that carries a private member.
///
/// # Security invariant
///
/// A private member discloses signing capability, so its presence fails the
/// check even when the value is empty or malformed. The rule never prints the
/// value, because the value is the material that must stay private.
fn key_privacy(entries: &[(usize, &Map<String, Value>)]) -> Vec<Failure> {
    let mut failures = Vec::new();
    for (index, object) in entries {
        for member in PRIVATE_MEMBERS {
            if object.contains_key(member) {
                failures.push(Failure::new(
                    JWKS_PRIVATE_MEMBER,
                    format!("key {index} carries the private member {member}"),
                ));
            }
        }
    }
    failures
}

/// Checks that the two well-known paths answered the same bytes.
///
/// # Security invariant
///
/// RFC 8414 section 3.1 and OpenID Connect Discovery section 4 place one
/// document at two paths for a root issuer. A difference between the two
/// answers would let a client read a different document depending on which
/// specification it followed, so the comparison is byte for byte.
#[must_use]
pub fn check_well_known(first: &[u8], second: &[u8]) -> Vec<Failure> {
    if first == second {
        return Vec::new();
    }
    vec![Failure::new(
        METADATA_WELL_KNOWN_MISMATCH,
        "the two well-known paths answered different bytes",
    )]
}

/// Checks that an advertised endpoint answered a status that the server
/// defines.
///
/// # Security invariant
///
/// An advertised endpoint must not answer `404`, because a client that followed
/// the document would learn that the route does not exist, and it must not
/// answer a server error, because a server error reports a fault rather than a
/// protocol answer. A `400` and a `405` are defined answers.
#[must_use]
pub fn check_endpoint_status(member: &str, status: u16) -> Vec<Failure> {
    if status == 404 || (500..=599).contains(&status) {
        return vec![Failure::new(
            METADATA_ENDPOINT_UNDEFINED,
            format!("{member} answered {status}"),
        )];
    }
    Vec::new()
}

/// Checks that a fetched document answered `200` with a JSON media type.
///
/// # Security invariant
///
/// A document at another status is not the document that the specification
/// defines, and a document with another media type is not JSON that a typed
/// client reads. The detail names the status and never the received media type,
/// so a report repeats no received text.
#[must_use]
pub fn check_document_response(
    label: &str,
    status: u16,
    content_type: Option<&str>,
) -> Vec<Failure> {
    let mut failures = Vec::new();
    if status != 200 {
        failures.push(Failure::new(
            DOCUMENT_STATUS,
            format!("{label} answered {status}"),
        ));
    }
    match content_type {
        Some(value)
            if value
                .split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json")) => {}
        Some(_) => failures.push(Failure::new(
            DOCUMENT_CONTENT_TYPE,
            format!("{label} carries a media type that is not JSON"),
        )),
        None => failures.push(Failure::new(
            DOCUMENT_CONTENT_TYPE,
            format!("{label} carries no media type"),
        )),
    }
    failures
}
