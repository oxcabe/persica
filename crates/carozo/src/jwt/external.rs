//! External federated JWT assertion and Identity Assertion Authorization Grant
//! (`oauth-id-jag+jwt`) signing and verification.

use serde::Serialize;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::audience::ResourceUri;
use crate::authorization_details::AuthorizationDetails;
use crate::client::ClientIdentifier;
use crate::entropy::TokenId;
use crate::external_key::{ExternalAlgorithm, ExternalKeySet};
use crate::fault::Fault;
use crate::federation::{ExternalIssuerUrl, TrustedIssuer, TrustedIssuerId};
use crate::grant::{ActorChain, FederatedSubject, TokenSubject};
use crate::issuer::{Endpoint, Issuer};
use crate::json_strict::parse_unique_json_object;
use crate::key::{Algorithm, KeyId};
use crate::scope::Scope;
use crate::time::{Timestamp, from_numeric_date, to_numeric_date};

use super::{
    Header, ID_JAG_TYPE_HEADER, encode_signing_input, has_forbidden_header_member,
    is_valid_client_assertion_jti, matches_sole_issuer_audience, parse_id_token_audiences,
    split_and_decode_compact_jws,
};

/// Maximum future clock skew permitted on an external assertion `iat` claim,
/// in milliseconds (60 seconds).
const MAX_EXTERNAL_IAT_FUTURE_SKEW_MS: i64 = 60_000;

/// Cross-protocol JWT `typ` values unconditionally refused on external
/// federated assertions to prevent token-confusion attacks.
const FORBIDDEN_EXTERNAL_TYP_VALUES: [&str; 5] = [
    "at+jwt",
    "dpop+jwt",
    "client-authentication+jwt",
    "secevent+jwt",
    ID_JAG_TYPE_HEADER,
];

/// Reason an external federated JWT assertion failed verification.
///
/// # Security invariant
///
/// Every variant is a closed unit enum carrying zero untrusted token bytes, so
/// error values cannot leak raw headers or claims into logs or error
/// responses.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ExternalAssertionError {
    /// The compact serialization, length bound, or base64url encoding is
    /// invalid.
    #[error("the external assertion is malformed")]
    Malformed,
    /// The protected header contains a forbidden parameter (`jwk`, `jku`,
    /// `x5u`, `x5c`, `crit`, or `b64`).
    #[error("the external assertion header contains a forbidden parameter")]
    ForbiddenHeader,
    /// The protected header names an algorithm that is unsupported or not
    /// allowed by the [`TrustedIssuer`] policy.
    #[error("the external assertion algorithm is unsupported")]
    UnsupportedAlgorithm,
    /// The protected header `typ` names a forbidden cross-protocol token type
    /// (`at+jwt`, `dpop+jwt`, `client-authentication+jwt`, `secevent+jwt`, or
    /// mismatched `oauth-id-jag+jwt`).
    #[error("the external assertion type header is forbidden")]
    ForbiddenTokenType,
    /// No active key in the [`ExternalKeySet`] matched the header `kid` and
    /// algorithm.
    #[error("the external assertion key identifier is unknown")]
    UnknownKey,
    /// The cryptographic signature did not verify over the received octets.
    #[error("the external assertion signature failed verification")]
    SignatureInvalid,
    /// The `iss` claim does not match the [`TrustedIssuer`] URL.
    #[error("the external assertion issuer does not match")]
    IssuerMismatch,
    /// The `aud` claim does not match the local issuer, the local token
    /// endpoint, or any configured `accepted_audiences` entry.
    #[error("the external assertion audience does not match")]
    AudienceMismatch,
    /// The `sub` claim does not match any configured [`crate::SubjectMatchRule`].
    #[error("the external assertion subject is not permitted")]
    SubjectMismatch,
    /// The assertion reached or passed its `exp` instant.
    #[error("the external assertion has expired")]
    Expired,
    /// The assertion `nbf` or `iat` lies in the future beyond allowed skew.
    #[error("the external assertion is not yet valid")]
    NotYetValid,
    /// The assertion age or total validity span exceeds `max_token_age`.
    #[error("the external assertion exceeds the maximum allowed age")]
    TokenTooOld,
    /// Required claims are absent, duplicated, or structurally invalid.
    #[error("the external assertion claims are malformed")]
    MalformedClaims,
}

/// Claims serialized into a signed Identity Assertion Authorization Grant
/// (`oauth-id-jag+jwt`) issued in the Identity Provider role.
#[derive(Serialize)]
struct IdJagPayload<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    resource: &'a str,
    client_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_details: Option<Value>,
    jti: String,
    iat: i64,
    exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    act: Option<&'a ActorChain>,
}

/// Validated inputs used to build one `oauth-id-jag+jwt` signing input.
pub(crate) struct IdJagClaims<'a> {
    /// Configured Identity Provider issuer identifier (`iss`).
    pub issuer: &'a Issuer,
    /// Authenticated principal or subject identifier (`sub`).
    pub subject: &'a TokenSubject,
    /// Target Resource Authorization Server issuer URL (`aud`, single string).
    pub target_issuer: &'a ExternalIssuerUrl,
    /// Target protected resource URI (`resource`, single string).
    pub resource: &'a ResourceUri,
    /// Target client identifier at the Resource Authorization Server
    /// (`client_id`).
    pub client_id: &'a ClientIdentifier,
    /// Effective granted scope (`scope`), omitted when empty.
    pub effective_scope: &'a Scope,
    /// Optional RFC 9396 rich authorization details (`authorization_details`).
    pub authorization_details: Option<&'a AuthorizationDetails>,
    /// Fresh single-use assertion identifier (`jti`).
    pub token_id: TokenId,
    /// Active signing key identifier (`kid`).
    pub key: &'a KeyId,
    /// Signature algorithm (`alg`).
    pub algorithm: Algorithm,
    /// Assertion issuance instant (`iat`).
    pub issued_at: Timestamp,
    /// Assertion expiry instant (`exp`).
    pub expires_at: Timestamp,
    /// Optional RFC 8693 delegation actor chain (`act`).
    pub actor_chain: Option<&'a ActorChain>,
}

/// Builds the JWS Signing Input of one Identity Assertion Authorization Grant
/// (`oauth-id-jag+jwt`).
///
/// # Security invariant
///
/// Sets `typ` to `"oauth-id-jag+jwt"`, binds `aud` to a single target issuer
/// string and `resource` to a single resource URI, and carries a freshly
/// minted `jti` so the Resource Authorization Server can enforce single-use
/// replay protection.
///
/// # Faults
///
/// Returns [`Fault::Invariant`] if JSON serialization fails.
pub(crate) fn id_jag_signing_input(claims: &IdJagClaims<'_>) -> Result<String, Fault> {
    let header = Header {
        alg: claims.algorithm.name(),
        typ: ID_JAG_TYPE_HEADER,
        kid: claims.key.as_str(),
    };
    let payload = IdJagPayload {
        iss: claims.issuer.as_str(),
        sub: claims.subject.as_str(),
        aud: claims.target_issuer.as_str(),
        resource: claims.resource.as_str(),
        client_id: claims.client_id.as_str(),
        scope: (!claims.effective_scope.is_empty()).then(|| claims.effective_scope.to_string()),
        authorization_details: claims
            .authorization_details
            .map(AuthorizationDetails::to_json_value),
        jti: claims.token_id.encode(),
        iat: to_numeric_date(claims.issued_at),
        exp: to_numeric_date(claims.expires_at),
        act: claims.actor_chain,
    };
    encode_signing_input(
        &header,
        &payload,
        "the ID-JAG header cannot be serialized",
        "the ID-JAG claims cannot be serialized",
    )
}

/// Closed policy selector distinguishing generic federated assertions from
/// strict `oauth-id-jag+jwt` assertions during shared envelope verification.
#[derive(Clone, Copy)]
enum ExternalEnvelopeKind {
    /// Generic external JWT assertion (forbids cross-protocol `typ`, accepts
    /// RFC 10070 Case A audiences, permits omitted `iat`).
    Generic,
    /// Identity Assertion Authorization Grant (requires `oauth-id-jag+jwt`,
    /// strict sole-issuer `aud`, and mandatory `iat`).
    IdJag,
}

/// Cryptographically verified external JWS envelope shared by
/// [`VerifiedExternalAssertion`] and [`VerifiedIdJagAssertion`].
struct VerifiedExternalEnvelope {
    claims: Map<String, Value>,
    sub: FederatedSubject,
    iat: Option<Timestamp>,
    exp: Timestamp,
    algorithm: ExternalAlgorithm,
    key_id: Option<KeyId>,
}

/// Verifies compact JWS framing, forbidden headers, `typ`, algorithm allowlist,
/// external key lookup, raw-octet signature, `iss`, `aud`, `exp`, `nbf`, `iat`,
/// `max_token_age`, and `sub` for one external federated assertion.
fn verify_external_jws_envelope(
    compact: &str,
    trusted_issuer: &TrustedIssuer,
    keys: &ExternalKeySet,
    as_issuer: &Issuer,
    now: Timestamp,
    kind: ExternalEnvelopeKind,
) -> Result<VerifiedExternalEnvelope, ExternalAssertionError> {
    let (header_b64, payload_b64, header_bytes, payload_bytes, signature) =
        split_and_decode_compact_jws(compact).map_err(|_| ExternalAssertionError::Malformed)?;

    let header =
        parse_unique_json_object(&header_bytes).ok_or(ExternalAssertionError::Malformed)?;
    if has_forbidden_header_member(&header) {
        return Err(ExternalAssertionError::ForbiddenHeader);
    }

    match kind {
        ExternalEnvelopeKind::Generic => match header.get("typ") {
            None => {}
            Some(Value::String(typ)) if !is_forbidden_external_typ(typ) => {}
            Some(_) => return Err(ExternalAssertionError::ForbiddenTokenType),
        },
        ExternalEnvelopeKind::IdJag => match header.get("typ").and_then(Value::as_str) {
            Some(typ) if is_id_jag_typ(typ) => {}
            _ => return Err(ExternalAssertionError::ForbiddenTokenType),
        },
    }

    let alg_str = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(ExternalAssertionError::UnsupportedAlgorithm)?;
    let algorithm = ExternalAlgorithm::parse_jws_alg(alg_str)
        .ok_or(ExternalAssertionError::UnsupportedAlgorithm)?;
    if !trusted_issuer.allows_algorithm(algorithm) {
        return Err(ExternalAssertionError::UnsupportedAlgorithm);
    }

    let key_id = match header.get("kid") {
        None => None,
        Some(Value::String(raw)) => {
            Some(KeyId::parse(raw).map_err(|_| ExternalAssertionError::UnknownKey)?)
        }
        Some(_) => return Err(ExternalAssertionError::UnknownKey),
    };

    let public = keys
        .select(key_id.as_ref(), algorithm, now)
        .ok_or(ExternalAssertionError::UnknownKey)?;

    let signing_input_len = header_b64.len() + 1 + payload_b64.len();
    let signing_input = &compact.as_bytes()[..signing_input_len];
    if !public.verify(algorithm, signing_input, &signature) {
        return Err(ExternalAssertionError::SignatureInvalid);
    }

    let claims =
        parse_unique_json_object(&payload_bytes).ok_or(ExternalAssertionError::MalformedClaims)?;

    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(ExternalAssertionError::IssuerMismatch)?;
    if iss != trusted_issuer.issuer_url().as_str() {
        return Err(ExternalAssertionError::IssuerMismatch);
    }

    let aud_value = claims
        .get("aud")
        .ok_or(ExternalAssertionError::AudienceMismatch)?;
    match kind {
        ExternalEnvelopeKind::Generic => {
            let aud_list = parse_id_token_audiences(aud_value)
                .map_err(|_| ExternalAssertionError::AudienceMismatch)?;
            let token_endpoint = as_issuer.endpoint_url(Endpoint::Token);
            let audience_matched = aud_list.iter().any(|entry| {
                entry == as_issuer.as_str()
                    || entry == token_endpoint.as_str()
                    || trusted_issuer
                        .accepted_audiences()
                        .iter()
                        .any(|accepted| accepted == entry)
            });
            if !audience_matched {
                return Err(ExternalAssertionError::AudienceMismatch);
            }
        }
        ExternalEnvelopeKind::IdJag => {
            // Enforce draft-ietf-oauth-identity-assertion-authz-grant-06 section
            // 4.4.1 and RFC 10070: `aud` must equal the local Resource AS issuer
            // identifier as either one string or a single-element array, never a
            // multi-element array or token endpoint URL.
            if !matches_sole_issuer_audience(aud_value, as_issuer) {
                return Err(ExternalAssertionError::AudienceMismatch);
            }
        }
    }

    let exp_secs = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(ExternalAssertionError::MalformedClaims)?;
    let exp = from_numeric_date(exp_secs).ok_or(ExternalAssertionError::MalformedClaims)?;
    if now.as_millis() >= exp.as_millis() {
        return Err(ExternalAssertionError::Expired);
    }

    if let Some(nbf_val) = claims.get("nbf") {
        let secs = nbf_val
            .as_i64()
            .ok_or(ExternalAssertionError::MalformedClaims)?;
        let nbf = from_numeric_date(secs).ok_or(ExternalAssertionError::MalformedClaims)?;
        if now.as_millis() < nbf.as_millis() {
            return Err(ExternalAssertionError::NotYetValid);
        }
    }

    let max_age_ms = i64::try_from(trusted_issuer.max_token_age().as_millis())
        .map_err(|_| ExternalAssertionError::MalformedClaims)?;
    let iat = match claims.get("iat") {
        None => match kind {
            ExternalEnvelopeKind::Generic => {
                if exp.as_millis().saturating_sub(now.as_millis()) > max_age_ms {
                    return Err(ExternalAssertionError::TokenTooOld);
                }
                None
            }
            ExternalEnvelopeKind::IdJag => return Err(ExternalAssertionError::MalformedClaims),
        },
        Some(value) => {
            let secs = value
                .as_i64()
                .ok_or(ExternalAssertionError::MalformedClaims)?;
            let instant = from_numeric_date(secs).ok_or(ExternalAssertionError::MalformedClaims)?;
            if instant.as_millis()
                > now
                    .as_millis()
                    .saturating_add(MAX_EXTERNAL_IAT_FUTURE_SKEW_MS)
            {
                return Err(ExternalAssertionError::NotYetValid);
            }
            if exp.as_millis() <= instant.as_millis() {
                return Err(ExternalAssertionError::MalformedClaims);
            }
            if now.as_millis().saturating_sub(instant.as_millis()) > max_age_ms
                || exp.as_millis().saturating_sub(instant.as_millis()) > max_age_ms
            {
                return Err(ExternalAssertionError::TokenTooOld);
            }
            Some(instant)
        }
    };

    let raw_sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .ok_or(ExternalAssertionError::MalformedClaims)?;
    let sub =
        FederatedSubject::parse(raw_sub).map_err(|_| ExternalAssertionError::MalformedClaims)?;
    if !trusted_issuer.matches_subject(sub.as_str()) {
        return Err(ExternalAssertionError::SubjectMismatch);
    }

    Ok(VerifiedExternalEnvelope {
        claims,
        sub,
        iat,
        exp,
        algorithm,
        key_id,
    })
}

/// Unforgeable witness proving that an external federated JWT assertion passed
/// cryptographic, cross-protocol, issuer, audience, subject, and lifetime
/// verification against a [`TrustedIssuer`] policy.
///
/// # Security invariant
///
/// Every field is private and construction occurs only through
/// [`VerifiedExternalAssertion::verify`]. Distinct at compile time from
/// [`crate::VerifiedAccessToken`], [`crate::VerifiedIdToken`], and
/// [`crate::VerifiedClientAssertion`], so an external assertion cannot stand
/// for a first-party token or client assertion.
///
/// ```compile_fail,E0451
/// # use carozo::VerifiedExternalAssertion;
/// let _forged = VerifiedExternalAssertion {
///     issuer_id: unreachable!(),
///     issuer_url: unreachable!(),
///     sub: unreachable!(),
///     jti: unreachable!(),
///     scope: unreachable!(),
///     iat: unreachable!(),
///     exp: unreachable!(),
///     algorithm: unreachable!(),
///     key_id: unreachable!(),
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedExternalAssertion {
    issuer_id: TrustedIssuerId,
    issuer_url: ExternalIssuerUrl,
    sub: FederatedSubject,
    jti: Option<String>,
    scope: Scope,
    iat: Option<Timestamp>,
    exp: Timestamp,
    algorithm: ExternalAlgorithm,
    key_id: Option<KeyId>,
}

impl VerifiedExternalAssertion {
    /// Verifies a compact external JWT assertion against `trusted_issuer`,
    /// `keys`, the local authorization server `as_issuer`, and `now`.
    ///
    /// # Security invariant
    ///
    /// Rejects forbidden header parameters and cross-protocol `typ` values
    /// (`at+jwt`, `dpop+jwt`, `client-authentication+jwt`, `secevent+jwt`, and
    /// `oauth-id-jag+jwt`), restricts `alg` to
    /// `trusted_issuer.allowed_algorithms()`, selects an active verification
    /// key at `now` from `keys`, verifies the signature over exact raw octets,
    /// enforces exact `iss` match, enforces RFC 10070 section 4 Case A `aud`
    /// matching (`as_issuer`, token endpoint, or
    /// `trusted_issuer.accepted_audiences()`), checks `exp`, `nbf`, `iat`, and
    /// `max_token_age`, and enforces `trusted_issuer.matches_subject(sub)`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ExternalAssertionError`] when any structural, cryptographic,
    /// policy, or claim check fails. Returns
    /// [`ExternalAssertionError::UnknownKey`] specifically when key lookup in
    /// `keys` misses so callers can perform a single forced key refresh.
    pub fn verify(
        compact: &str,
        trusted_issuer: &TrustedIssuer,
        keys: &ExternalKeySet,
        as_issuer: &Issuer,
        now: Timestamp,
    ) -> Result<VerifiedExternalAssertion, ExternalAssertionError> {
        let env = verify_external_jws_envelope(
            compact,
            trusted_issuer,
            keys,
            as_issuer,
            now,
            ExternalEnvelopeKind::Generic,
        )?;

        let jti = match env.claims.get("jti") {
            None => None,
            Some(value) => {
                let raw = value
                    .as_str()
                    .ok_or(ExternalAssertionError::MalformedClaims)?;
                if !is_valid_client_assertion_jti(raw) {
                    return Err(ExternalAssertionError::MalformedClaims);
                }
                Some(raw.to_owned())
            }
        };

        let scope = match env.claims.get("scope") {
            None => Scope::empty(),
            Some(value) => {
                let raw = value
                    .as_str()
                    .ok_or(ExternalAssertionError::MalformedClaims)?;
                if raw.is_empty() {
                    Scope::empty()
                } else {
                    Scope::parse(raw).map_err(|_| ExternalAssertionError::MalformedClaims)?
                }
            }
        };

        Ok(VerifiedExternalAssertion {
            issuer_id: trusted_issuer.id().clone(),
            issuer_url: trusted_issuer.issuer_url().clone(),
            sub: env.sub,
            jti,
            scope,
            iat: env.iat,
            exp: env.exp,
            algorithm: env.algorithm,
            key_id: env.key_id,
        })
    }

    /// Returns the registered [`TrustedIssuerId`] that verified this assertion.
    #[must_use]
    pub fn issuer_id(&self) -> &TrustedIssuerId {
        &self.issuer_id
    }

    /// Returns the verified external issuer URL (`iss`).
    #[must_use]
    pub fn issuer_url(&self) -> &ExternalIssuerUrl {
        &self.issuer_url
    }

    /// Returns the verified federated subject identifier (`sub`).
    #[must_use]
    pub fn subject(&self) -> &FederatedSubject {
        &self.sub
    }

    /// Returns the verified optional JWT identifier (`jti`).
    #[must_use]
    pub fn jti(&self) -> Option<&str> {
        self.jti.as_deref()
    }

    /// Returns the verified optional scope set (`scope`).
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Returns the verified issuance instant (`iat`), when present.
    #[must_use]
    pub const fn issued_at(&self) -> Option<Timestamp> {
        self.iat
    }

    /// Returns the verified expiry instant (`exp`).
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.exp
    }

    /// Returns the verified signature algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> ExternalAlgorithm {
        self.algorithm
    }

    /// Returns the key identifier (`kid`) from the protected header, when
    /// present.
    #[must_use]
    pub fn key_id(&self) -> Option<&KeyId> {
        self.key_id.as_ref()
    }
}

/// Extracts the unverified `iss` claim as an [`ExternalIssuerUrl`] from a
/// structurally framed compact external assertion for trusted-issuer lookup
/// before cryptographic verification.
///
/// # Security invariant
///
/// Never grants authentication or authorization. Callers must resolve the
/// [`TrustedIssuer`] policy and pass its validated [`ExternalKeySet`] into
/// [`VerifiedExternalAssertion::verify`] before trusting any claim.
pub(crate) fn extract_unverified_external_issuer(
    compact: &str,
) -> Result<ExternalIssuerUrl, ExternalAssertionError> {
    let (_, _, _, payload_bytes, _) =
        split_and_decode_compact_jws(compact).map_err(|_| ExternalAssertionError::Malformed)?;
    let claims =
        parse_unique_json_object(&payload_bytes).ok_or(ExternalAssertionError::MalformedClaims)?;
    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(ExternalAssertionError::IssuerMismatch)?;
    ExternalIssuerUrl::parse(iss).map_err(|_| ExternalAssertionError::IssuerMismatch)
}

/// Strips an optional case-insensitive `application/` media-type prefix on
/// ASCII byte boundaries without slicing inside UTF-8 code points.
fn strip_application_prefix(typ: &str) -> &[u8] {
    let bytes = typ.as_bytes();
    if bytes.len() > 12 && bytes[..12].eq_ignore_ascii_case(b"application/") {
        &bytes[12..]
    } else {
        bytes
    }
}

/// Returns `true` when `typ` matches a forbidden cross-protocol token type
/// (with optional `application/` prefix, case-insensitive).
pub(super) fn is_forbidden_external_typ(typ: &str) -> bool {
    let stripped = strip_application_prefix(typ);
    FORBIDDEN_EXTERNAL_TYP_VALUES
        .iter()
        .any(|forbidden| stripped.eq_ignore_ascii_case(forbidden.as_bytes()))
}

/// Returns `true` when `typ` matches `oauth-id-jag+jwt` (with optional
/// `application/` prefix, case-insensitive).
fn is_id_jag_typ(typ: &str) -> bool {
    strip_application_prefix(typ).eq_ignore_ascii_case(ID_JAG_TYPE_HEADER.as_bytes())
}

/// Reports whether the unverified protected header of `compact` declares
/// `typ` equal to `oauth-id-jag+jwt` (with optional `application/` prefix).
///
/// # Security invariant
///
/// Used only to dispatch between generic external assertions and dedicated
/// [`VerifiedIdJagAssertion`] verification; never grants trust on its own.
pub(crate) fn extract_unverified_typ_is_id_jag(compact: &str) -> bool {
    let Ok((_, _, header_bytes, _, _)) = split_and_decode_compact_jws(compact) else {
        return false;
    };
    let Some(header) = parse_unique_json_object(&header_bytes) else {
        return false;
    };
    header
        .get("typ")
        .and_then(Value::as_str)
        .is_some_and(is_id_jag_typ)
}

/// Unforgeable witness proving that an Identity Assertion Authorization Grant
/// (`oauth-id-jag+jwt`) passed strict RFC 10070 and ID-JAG cryptographic,
/// header, issuer, single-recipient audience, subject, client, resource, and
/// lifetime verification against a [`TrustedIssuer`] policy.
///
/// # Security invariant
///
/// Every field is private, and construction occurs only through
/// [`VerifiedIdJagAssertion::verify`]. Enforces `typ == "oauth-id-jag+jwt"`,
/// requires `aud` to match `as_issuer` as a single string or a single-element
/// array per ID-JAG draft-06 section 4.4.1 (rejecting multi-element arrays,
/// token endpoint URLs, and `accepted_audiences` relaxation), enforces
/// mandatory `jti`, `iat`, `exp`, `client_id`, and `resource`, and preserves
/// optional `scope`, `authorization_details`, and `act` delegation chains.
///
/// ```compile_fail,E0451
/// # use carozo::VerifiedIdJagAssertion;
/// let _forged = VerifiedIdJagAssertion {
///     issuer_id: unreachable!(),
///     issuer_url: unreachable!(),
///     sub: unreachable!(),
///     resource: unreachable!(),
///     client_id: unreachable!(),
///     scope: unreachable!(),
///     authorization_details: unreachable!(),
///     jti: unreachable!(),
///     iat: unreachable!(),
///     exp: unreachable!(),
///     act: unreachable!(),
///     algorithm: unreachable!(),
///     key_id: unreachable!(),
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIdJagAssertion {
    issuer_id: TrustedIssuerId,
    issuer_url: ExternalIssuerUrl,
    sub: FederatedSubject,
    resource: ResourceUri,
    client_id: ClientIdentifier,
    scope: Scope,
    authorization_details: Option<AuthorizationDetails>,
    jti: String,
    iat: Timestamp,
    exp: Timestamp,
    act: Option<ActorChain>,
    algorithm: ExternalAlgorithm,
    key_id: Option<KeyId>,
}

impl VerifiedIdJagAssertion {
    /// Verifies a compact `oauth-id-jag+jwt` assertion against
    /// `trusted_issuer`, `keys`, the local authorization server `as_issuer`,
    /// and `now`.
    ///
    /// # Security invariant
    ///
    /// Requires `typ` to be `oauth-id-jag+jwt` and checks the header, allowed
    /// algorithm, signature, issuer, and subject against the trusted issuer.
    /// The sole audience must equal `as_issuer`. Both a string and an array
    /// containing that one string are valid.
    ///
    /// Checks the validity interval and maximum token age. Requires `iat`,
    /// a bounded `jti`, a client identifier, and a resource URI. The caller
    /// remains responsible for enforcing single use of the assertion.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ExternalAssertionError`] when any structural, cryptographic,
    /// policy, or claim check fails. Returns
    /// [`ExternalAssertionError::UnknownKey`] specifically when key lookup in
    /// `keys` misses so callers can perform one bounded key refresh.
    pub fn verify(
        compact: &str,
        trusted_issuer: &TrustedIssuer,
        keys: &ExternalKeySet,
        as_issuer: &Issuer,
        now: Timestamp,
    ) -> Result<VerifiedIdJagAssertion, ExternalAssertionError> {
        let env = verify_external_jws_envelope(
            compact,
            trusted_issuer,
            keys,
            as_issuer,
            now,
            ExternalEnvelopeKind::IdJag,
        )?;
        let iat = env.iat.ok_or(ExternalAssertionError::MalformedClaims)?;

        let raw_jti = env
            .claims
            .get("jti")
            .and_then(Value::as_str)
            .ok_or(ExternalAssertionError::MalformedClaims)?;
        if !is_valid_client_assertion_jti(raw_jti) {
            return Err(ExternalAssertionError::MalformedClaims);
        }

        let raw_client_id = env
            .claims
            .get("client_id")
            .and_then(Value::as_str)
            .ok_or(ExternalAssertionError::MalformedClaims)?;
        let client_id = ClientIdentifier::parse_protocol(raw_client_id)
            .map_err(|_| ExternalAssertionError::MalformedClaims)?;

        let raw_resource = env
            .claims
            .get("resource")
            .and_then(Value::as_str)
            .ok_or(ExternalAssertionError::MalformedClaims)?;
        let resource = ResourceUri::parse(raw_resource)
            .map_err(|_| ExternalAssertionError::MalformedClaims)?;

        let scope = match env.claims.get("scope") {
            None => Scope::empty(),
            Some(value) => {
                let raw = value
                    .as_str()
                    .ok_or(ExternalAssertionError::MalformedClaims)?;
                Scope::parse_optional(raw).map_err(|_| ExternalAssertionError::MalformedClaims)?
            }
        };

        let authorization_details = match env.claims.get("authorization_details") {
            None => None,
            Some(value) => Some(
                AuthorizationDetails::from_json_value(value)
                    .map_err(|_| ExternalAssertionError::MalformedClaims)?,
            ),
        };

        let act = match env.claims.get("act") {
            None => None,
            Some(value) => Some(
                ActorChain::from_json_value(value)
                    .map_err(|_| ExternalAssertionError::MalformedClaims)?,
            ),
        };

        Ok(VerifiedIdJagAssertion {
            issuer_id: trusted_issuer.id().clone(),
            issuer_url: trusted_issuer.issuer_url().clone(),
            sub: env.sub,
            resource,
            client_id,
            scope,
            authorization_details,
            jti: raw_jti.to_owned(),
            iat,
            exp: env.exp,
            act,
            algorithm: env.algorithm,
            key_id: env.key_id,
        })
    }

    /// Returns the registered [`TrustedIssuerId`] that verified this ID-JAG.
    #[must_use]
    pub fn issuer_id(&self) -> &TrustedIssuerId {
        &self.issuer_id
    }

    /// Returns the verified external Identity Provider issuer URL (`iss`).
    #[must_use]
    pub fn issuer_url(&self) -> &ExternalIssuerUrl {
        &self.issuer_url
    }

    /// Returns the verified federated subject identifier (`sub`).
    #[must_use]
    pub fn subject(&self) -> &FederatedSubject {
        &self.sub
    }

    /// Returns the verified target resource URI (`resource`).
    #[must_use]
    pub fn resource(&self) -> &ResourceUri {
        &self.resource
    }

    /// Returns the verified client identifier (`client_id`).
    #[must_use]
    pub fn client_id(&self) -> &ClientIdentifier {
        &self.client_id
    }

    /// Returns the verified scope set (`scope`), which can be empty when
    /// `authorization_details` carries the grant.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Returns the verified optional RFC 9396 `authorization_details`.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.authorization_details.as_ref()
    }

    /// Returns the verified mandatory single-use JWT identifier (`jti`).
    #[must_use]
    pub fn jti(&self) -> &str {
        &self.jti
    }

    /// Returns the verified issuance instant (`iat`).
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.iat
    }

    /// Returns the verified expiry instant (`exp`).
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.exp
    }

    /// Returns the verified optional RFC 8693 delegation actor chain (`act`).
    #[must_use]
    pub fn act(&self) -> Option<&ActorChain> {
        self.act.as_ref()
    }

    /// Returns the verified signature algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> ExternalAlgorithm {
        self.algorithm
    }

    /// Returns the optional key identifier (`kid`) from the protected header.
    #[must_use]
    pub fn key_id(&self) -> Option<&KeyId> {
        self.key_id.as_ref()
    }
}
