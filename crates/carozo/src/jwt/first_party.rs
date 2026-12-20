//! First-party access token, OpenID Connect ID token, and logout hint signing
//! and verification.

use serde::Serialize;
use serde_json::{Map, Value};
use subtle::ConstantTimeEq as _;

use crate::audience::Audience;
use crate::authorization_details::AuthorizationDetails;
use crate::client::ClientIdentifier;
use crate::entropy::TokenId;
use crate::fault::Fault;
use crate::federation::validate_external_claim_str;
use crate::grant::{ActorChain, TokenSubject};
use crate::issuer::Issuer;
use crate::json_strict::parse_unique_json_object;
use crate::key::{Algorithm, JwkThumbprint, KeyId, PublicKeySet};
use crate::mfa::{Acr, Amr, AuthStrength};
use crate::mtls::{CertThumbprint, ConfirmationClaim};
use crate::principal::PrincipalId;
use crate::scope::Scope;
use crate::session::Nonce;
use crate::time::{Timestamp, from_numeric_date, to_numeric_date};

use super::{
    ACCESS_TOKEN_TYPE, Header, ID_TOKEN_TYPE, TokenVerificationError, compute_at_hash,
    encode_signing_input, has_forbidden_header_member, parse_id_token_audiences,
    split_and_decode_compact_jws,
};

/// The `cnf` confirmation claim binding an access token either to a DPoP JWK
/// thumbprint (RFC 9449 section 6.1) or to an X.509 client certificate SHA-256
/// thumbprint (RFC 8705 section 3.1).
#[derive(Serialize)]
#[serde(untagged)]
enum WireConfirmationClaim<'a> {
    Dpop {
        jkt: &'a str,
    },
    Mtls {
        #[serde(rename = "x5t#S256")]
        x5t_s256: String,
    },
}

fn wire_confirmation_claim(confirmation: &ConfirmationClaim) -> WireConfirmationClaim<'_> {
    match confirmation {
        ConfirmationClaim::DpopJkt(jkt) => WireConfirmationClaim::Dpop { jkt: jkt.as_str() },
        ConfirmationClaim::CertThumbprint(thumbprint) => WireConfirmationClaim::Mtls {
            x5t_s256: thumbprint.encode(),
        },
    }
}

/// The claims that RFC 9068 section 2.2 requires on access tokens.
#[derive(Serialize)]
struct AccessTokenPayload<'a> {
    iss: &'a str,
    exp: i64,
    aud: AudienceClaim<'a>,
    sub: &'a str,
    client_id: &'a str,
    iat: i64,
    jti: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_details: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acr: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    amr: Option<Vec<&'static str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cnf: Option<WireConfirmationClaim<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    act: Option<&'a ActorChain>,
}

/// The claims that OpenID Connect Core 1.0 section 2 defines on ID tokens.
#[derive(Serialize)]
struct IdTokenPayload<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    exp: i64,
    iat: i64,
    auth_time: i64,
    acr: &'a str,
    amr: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    at_hash: Option<&'a str>,
}

/// Validated inputs used to build one RFC 9068 `at+jwt` signing input.
pub(crate) struct AccessTokenClaims<'a> {
    /// Subject (`sub`) of the access token (principal, service-account client,
    /// or federated workload).
    pub subject: &'a TokenSubject,
    /// Owning client identifier (`client_id`).
    pub client_id: &'a ClientIdentifier,
    /// Target resource audience (`aud`).
    pub audience: &'a Audience,
    /// Effective granted scope (`scope`).
    pub effective_scope: &'a Scope,
    /// Optional RFC 9396 rich authorization details (`authorization_details`).
    pub authorization_details: Option<&'a AuthorizationDetails>,
    /// Optional original principal authentication instant (`auth_time`,
    /// interactive grants only).
    pub auth_time: Option<Timestamp>,
    /// Optional principal authentication strength (`acr` and `amr`,
    /// interactive grants only).
    pub auth_strength: Option<AuthStrength>,
    /// Per-token identifier (`jti`).
    pub token_id: TokenId,
    /// Configured issuer identifier (`iss`).
    pub issuer: &'a Issuer,
    /// Active signing key identifier (`kid`).
    pub key: &'a KeyId,
    /// Signature algorithm (`alg`).
    pub algorithm: Algorithm,
    /// Token issuance instant (`iat`).
    pub issued_at: Timestamp,
    /// Token expiry instant (`exp`).
    pub expires_at: Timestamp,
    /// Optional sender confirmation claim (`cnf.jkt` or `cnf.x5t#S256`).
    pub confirmation: Option<&'a ConfirmationClaim>,
    /// Optional RFC 8693 delegation actor chain (`act`).
    pub actor_chain: Option<&'a ActorChain>,
}

/// Validated inputs used to build one OpenID Connect ID token signing input.
pub(crate) struct IdTokenClaims<'a> {
    /// Configured issuer identifier (`iss`).
    pub issuer: &'a Issuer,
    /// Authenticated principal identifier (`sub`).
    pub subject: &'a PrincipalId,
    /// Relying party client identifier (`aud`).
    pub client_id: &'a ClientIdentifier,
    /// Active signing key identifier (`kid`).
    pub key: &'a KeyId,
    /// Signature algorithm (`alg`).
    pub algorithm: Algorithm,
    /// Token issuance instant (`iat`).
    pub issued_at: Timestamp,
    /// Token expiry instant (`exp`).
    pub expires_at: Timestamp,
    /// Original principal authentication instant (`auth_time`).
    pub auth_time: Timestamp,
    /// Authentication strength (`acr` and `amr`).
    pub auth_strength: AuthStrength,
    /// Optional OpenID Connect replay `nonce`.
    pub nonce: Option<&'a Nonce>,
    /// Optional `at_hash` binding the paired access token.
    pub at_hash: Option<&'a str>,
}

/// The `aud` claim, encoded as a string for one recipient or an array for
/// multiple recipients.
#[derive(Serialize)]
#[serde(untagged)]
enum AudienceClaim<'a> {
    One(&'a str),
    Many(Vec<&'a str>),
}

/// Builds the JWS Signing Input of one RFC 9068 access token for either a
/// principal grant or a `client_credentials` service-account grant.
///
/// # Security invariant
///
/// Sets `typ` to `"at+jwt"`, reads every claim from validated domain values,
/// and constructs the signing input once from exact encoded bytes.
///
/// # Faults
///
/// Returns [`Fault::Invariant`] if JSON serialization fails.
pub(crate) fn access_token_signing_input(claims: &AccessTokenClaims<'_>) -> Result<String, Fault> {
    let header = Header {
        alg: claims.algorithm.name(),
        typ: ACCESS_TOKEN_TYPE,
        kid: claims.key.as_str(),
    };
    let payload = AccessTokenPayload {
        iss: claims.issuer.as_str(),
        exp: to_numeric_date(claims.expires_at),
        aud: audience_claim(claims.audience),
        sub: claims.subject.as_str(),
        client_id: claims.client_id.as_str(),
        iat: to_numeric_date(claims.issued_at),
        jti: claims.token_id.encode(),
        scope: (!claims.effective_scope.is_empty()).then(|| claims.effective_scope.to_string()),
        authorization_details: claims
            .authorization_details
            .map(AuthorizationDetails::to_json_value),
        auth_time: claims.auth_time.map(to_numeric_date),
        acr: claims.auth_strength.map(|strength| strength.acr().as_str()),
        amr: claims
            .auth_strength
            .map(|strength| strength.amr().as_strs()),
        cnf: claims.confirmation.map(wire_confirmation_claim),
        act: claims.actor_chain,
    };
    encode_signing_input(
        &header,
        &payload,
        "the access token header cannot be serialized",
        "the access token claims cannot be serialized",
    )
}

/// Builds the JWS Signing Input of one OpenID Connect ID token.
///
/// # Security invariant
///
/// Sets `typ` to `"JWT"` (distinct from `"at+jwt"` so access tokens and ID
/// tokens cannot be substituted), binds `aud` to the relying party's
/// [`ClientIdentifier`], preserves original `auth_time`, and emits `nonce` and
/// `at_hash` only from validated inputs.
///
/// # Faults
///
/// Returns [`Fault::Invariant`] if JSON serialization fails.
pub(crate) fn id_token_signing_input(claims: &IdTokenClaims<'_>) -> Result<String, Fault> {
    let header = Header {
        alg: claims.algorithm.name(),
        typ: ID_TOKEN_TYPE,
        kid: claims.key.as_str(),
    };
    let payload = IdTokenPayload {
        iss: claims.issuer.as_str(),
        sub: claims.subject.as_str(),
        aud: claims.client_id.as_str(),
        exp: to_numeric_date(claims.expires_at),
        iat: to_numeric_date(claims.issued_at),
        auth_time: to_numeric_date(claims.auth_time),
        acr: claims.auth_strength.acr().as_str(),
        amr: claims.auth_strength.amr().as_strs(),
        nonce: claims.nonce.map(Nonce::as_str),
        at_hash: claims.at_hash,
    };
    encode_signing_input(
        &header,
        &payload,
        "the identifier token header cannot be serialized",
        "the identifier token claims cannot be serialized",
    )
}

fn audience_claim(audience: &Audience) -> AudienceClaim<'_> {
    let entries: Vec<&str> = audience.entries().collect();
    match entries.as_slice() {
        [one] => AudienceClaim::One(one),
        _ => AudienceClaim::Many(entries),
    }
}

/// Cryptographically verified JWS envelope shared by first-party witness
/// constructors.
struct VerifiedEnvelope {
    algorithm: Algorithm,
    key_id: KeyId,
    typ: Option<String>,
    claims: Map<String, Value>,
    iat: Timestamp,
    exp: Timestamp,
}

/// Verifies compact JWS framing, protected headers, signature over exact raw
/// octets, issuer equality, and `iat < exp` numeric dates.
fn verify_jws_envelope(
    compact: &str,
    expected_issuer: &Issuer,
    keys: &PublicKeySet,
) -> Result<VerifiedEnvelope, TokenVerificationError> {
    let (header_b64, payload_b64, header_bytes, payload_bytes, signature) =
        split_and_decode_compact_jws(compact)?;

    let header =
        parse_unique_json_object(&header_bytes).ok_or(TokenVerificationError::Malformed)?;
    if has_forbidden_header_member(&header) {
        return Err(TokenVerificationError::ForbiddenHeader);
    }

    let alg_str = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(TokenVerificationError::UnsupportedAlgorithm)?;
    let algorithm =
        Algorithm::parse_jws_verify(alg_str).ok_or(TokenVerificationError::UnsupportedAlgorithm)?;

    if signature.len() != algorithm.signature_length() {
        return Err(TokenVerificationError::Malformed);
    }

    let typ = match header.get("typ") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(TokenVerificationError::WrongTokenType),
    };

    let kid_str = header
        .get("kid")
        .and_then(Value::as_str)
        .ok_or(TokenVerificationError::UnknownKey)?;
    let key_id = KeyId::parse(kid_str).map_err(|_| TokenVerificationError::UnknownKey)?;

    let public = keys
        .keys()
        .iter()
        .find(|entry| entry.key_id() == &key_id)
        .ok_or(TokenVerificationError::UnknownKey)?;
    if public.algorithm() != algorithm {
        return Err(TokenVerificationError::UnsupportedAlgorithm);
    }

    // Verify signature over the exact received `<header>.<payload>` octets.
    let signing_input_len = header_b64.len() + 1 + payload_b64.len();
    let signing_input = &compact.as_bytes()[..signing_input_len];
    if !public.verify_jws_signature(signing_input, &signature) {
        return Err(TokenVerificationError::SignatureInvalid);
    }

    let claims =
        parse_unique_json_object(&payload_bytes).ok_or(TokenVerificationError::MalformedClaims)?;
    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(TokenVerificationError::IssuerMismatch)?;
    if iss != expected_issuer.as_str() {
        return Err(TokenVerificationError::IssuerMismatch);
    }

    let iat_secs = claims
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or(TokenVerificationError::MalformedClaims)?;
    let exp_secs = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(TokenVerificationError::MalformedClaims)?;
    let iat = from_numeric_date(iat_secs).ok_or(TokenVerificationError::MalformedClaims)?;
    let exp = from_numeric_date(exp_secs).ok_or(TokenVerificationError::MalformedClaims)?;
    if exp.as_millis() <= iat.as_millis() {
        return Err(TokenVerificationError::MalformedClaims);
    }

    Ok(VerifiedEnvelope {
        algorithm,
        key_id,
        typ,
        claims,
        iat,
        exp,
    })
}

/// Accepts an absent authentication context or one complete, consistent
/// `acr` and `amr` pair from a first-party token.
fn parse_auth_strength(
    claims: &Map<String, Value>,
) -> Result<Option<AuthStrength>, TokenVerificationError> {
    match (claims.get("acr"), claims.get("amr")) {
        (None, None) => Ok(None),
        (Some(acr), Some(amr)) => {
            let acr = acr
                .as_str()
                .and_then(Acr::parse)
                .ok_or(TokenVerificationError::MalformedClaims)?;
            AuthStrength::try_from_parts(acr, parse_amr_claim(amr)?)
                .map(Some)
                .ok_or(TokenVerificationError::MalformedClaims)
        }
        _ => Err(TokenVerificationError::MalformedClaims),
    }
}

/// Parses a bounded JSON array `amr` claim into an [`Amr`] value.
fn parse_amr_claim(value: &Value) -> Result<Amr, TokenVerificationError> {
    let items = value
        .as_array()
        .ok_or(TokenVerificationError::MalformedClaims)?;
    if items.is_empty() || items.len() > 8 {
        return Err(TokenVerificationError::MalformedClaims);
    }
    let mut raw_methods = Vec::with_capacity(items.len());
    for item in items {
        raw_methods.push(
            item.as_str()
                .ok_or(TokenVerificationError::MalformedClaims)?,
        );
    }
    Amr::parse_slice(&raw_methods).ok_or(TokenVerificationError::MalformedClaims)
}

/// Parses an access-token `aud` claim encoded as either one string or a
/// non-empty array of strings.
fn parse_audience_claim(value: &Value) -> Option<Audience> {
    match value {
        Value::String(one) => Audience::parse(&[one.as_str()]).ok(),
        Value::Array(items) if !items.is_empty() => {
            let mut entries = Vec::with_capacity(items.len());
            for item in items {
                entries.push(item.as_str()?);
            }
            Audience::parse(&entries).ok()
        }
        _ => None,
    }
}

/// Unforgeable witness proving that an RFC 9068 `at+jwt` access token passed
/// full cryptographic, header, issuer, and expiry verification.
///
/// # Security invariant
///
/// Every field is private and construction occurs only through
/// [`VerifiedAccessToken::verify`], guaranteeing that signature verification,
/// `typ == "at+jwt"`, exact `iss` match, and `now < exp` all succeeded.
///
/// ```compile_fail,E0451
/// # use carozo::VerifiedAccessToken;
/// // Witness structs cannot be forged via struct literals outside `carozo`.
/// let _forged = VerifiedAccessToken {
///     jti: unreachable!(),
///     sub: unreachable!(),
///     client_id: unreachable!(),
///     aud: unreachable!(),
///     scope: unreachable!(),
///     iat: unreachable!(),
///     exp: unreachable!(),
///     algorithm: unreachable!(),
///     key_id: unreachable!(),
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAccessToken {
    jti: TokenId,
    sub: String,
    client_id: ClientIdentifier,
    aud: Audience,
    scope: Scope,
    authorization_details: Option<AuthorizationDetails>,
    auth_time: Option<Timestamp>,
    auth_strength: Option<AuthStrength>,
    confirmation: Option<ConfirmationClaim>,
    act: Option<ActorChain>,
    iat: Timestamp,
    exp: Timestamp,
    algorithm: Algorithm,
    key_id: KeyId,
}

impl VerifiedAccessToken {
    /// Verifies a compact `at+jwt` access token against `expected_issuer`,
    /// `keys`, and the current instant `now`.
    ///
    /// # Security invariant
    ///
    /// Enforces `typ == "at+jwt"`, valid signature under a published `ES256`,
    /// `Ed25519`, `ES384`, or `ML-DSA` key, exact `iss` match,
    /// duplicate-key-free JSON, and strict `now < exp` before returning a
    /// witness.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TokenVerificationError`] when any structural, cryptographic,
    /// or claim invariant fails.
    pub fn verify(
        compact: &str,
        expected_issuer: &Issuer,
        keys: &PublicKeySet,
        now: Timestamp,
    ) -> Result<VerifiedAccessToken, TokenVerificationError> {
        let token = Self::verify_ignoring_expiry(compact, expected_issuer, keys)?;
        if now.as_millis() >= token.exp.as_millis() {
            return Err(TokenVerificationError::Expired);
        }
        Ok(token)
    }

    /// Verifies an `at+jwt` access token signature and claims without rejecting
    /// expired tokens, exclusively for RFC 7009 revocation lookups where an
    /// expired access token might still identify an active grant.
    pub(crate) fn verify_ignoring_expiry(
        compact: &str,
        expected_issuer: &Issuer,
        keys: &PublicKeySet,
    ) -> Result<VerifiedAccessToken, TokenVerificationError> {
        let env = verify_jws_envelope(compact, expected_issuer, keys)?;
        if env.typ.as_deref() != Some(ACCESS_TOKEN_TYPE) {
            return Err(TokenVerificationError::WrongTokenType);
        }

        let jti = TokenId::parse(
            env.claims
                .get("jti")
                .and_then(Value::as_str)
                .ok_or(TokenVerificationError::MalformedClaims)?,
        )
        .map_err(|_| TokenVerificationError::MalformedClaims)?;
        let raw_sub = env
            .claims
            .get("sub")
            .and_then(Value::as_str)
            .ok_or(TokenVerificationError::MalformedClaims)?;
        if validate_external_claim_str(raw_sub).is_err() {
            return Err(TokenVerificationError::MalformedClaims);
        }
        let sub = raw_sub.to_owned();
        let client_id = ClientIdentifier::parse_protocol(
            env.claims
                .get("client_id")
                .and_then(Value::as_str)
                .ok_or(TokenVerificationError::MalformedClaims)?,
        )
        .map_err(|_| TokenVerificationError::MalformedClaims)?;
        let aud = parse_audience_claim(
            env.claims
                .get("aud")
                .ok_or(TokenVerificationError::MalformedClaims)?,
        )
        .ok_or(TokenVerificationError::MalformedClaims)?;
        let scope = match env.claims.get("scope") {
            None => Scope::empty(),
            Some(value) => Scope::parse(
                value
                    .as_str()
                    .ok_or(TokenVerificationError::MalformedClaims)?,
            )
            .map_err(|_| TokenVerificationError::MalformedClaims)?,
        };
        let confirmation = match env.claims.get("cnf") {
            None => None,
            Some(value) => {
                let obj = value
                    .as_object()
                    .ok_or(TokenVerificationError::MalformedClaims)?;
                match (obj.get("jkt"), obj.get("x5t#S256")) {
                    (Some(jkt_val), None) => {
                        let jkt_raw = jkt_val
                            .as_str()
                            .ok_or(TokenVerificationError::MalformedClaims)?;
                        let jkt = JwkThumbprint::parse(jkt_raw)
                            .map_err(|_| TokenVerificationError::MalformedClaims)?;
                        Some(ConfirmationClaim::DpopJkt(jkt))
                    }
                    (None, Some(x5t_val)) => {
                        let x5t_raw = x5t_val
                            .as_str()
                            .ok_or(TokenVerificationError::MalformedClaims)?;
                        let thumbprint = CertThumbprint::parse(x5t_raw)
                            .map_err(|_| TokenVerificationError::MalformedClaims)?;
                        Some(ConfirmationClaim::CertThumbprint(thumbprint))
                    }
                    _ => return Err(TokenVerificationError::MalformedClaims),
                }
            }
        };
        let authorization_details = match env.claims.get("authorization_details") {
            None => None,
            Some(value) => Some(
                AuthorizationDetails::from_json_value(value)
                    .map_err(|_| TokenVerificationError::MalformedClaims)?,
            ),
        };
        let auth_time = match env.claims.get("auth_time") {
            None => None,
            Some(value) => {
                let secs = value
                    .as_i64()
                    .ok_or(TokenVerificationError::MalformedClaims)?;
                Some(from_numeric_date(secs).ok_or(TokenVerificationError::MalformedClaims)?)
            }
        };
        let auth_strength = parse_auth_strength(&env.claims)?;
        let act = match env.claims.get("act") {
            None => None,
            Some(value) => Some(
                ActorChain::from_json_value(value)
                    .map_err(|_| TokenVerificationError::MalformedClaims)?,
            ),
        };

        Ok(VerifiedAccessToken {
            jti,
            sub,
            client_id,
            aud,
            scope,
            authorization_details,
            auth_time,
            auth_strength,
            confirmation,
            act,
            iat: env.iat,
            exp: env.exp,
            algorithm: env.algorithm,
            key_id: env.key_id,
        })
    }

    /// Returns the verified per-token identifier (`jti`).
    #[must_use]
    pub fn jti(&self) -> &TokenId {
        &self.jti
    }

    /// Returns the verified subject identifier (`sub`), which identifies a
    /// principal, a `client_credentials` client, or a federated workload.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.sub
    }

    /// Returns the verified owning client (`client_id`).
    #[must_use]
    pub fn client_id(&self) -> &ClientIdentifier {
        &self.client_id
    }

    /// Returns the verified resource audience (`aud`).
    #[must_use]
    pub fn audience(&self) -> &Audience {
        &self.aud
    }

    /// Returns the verified granted scope set (`scope`).
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Returns the verified RFC 9396 rich authorization details
    /// (`authorization_details`), when present.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.authorization_details.as_ref()
    }

    /// Returns the verified original principal authentication instant
    /// (`auth_time`), when present on an interactive access token.
    #[must_use]
    pub const fn auth_time(&self) -> Option<Timestamp> {
        self.auth_time
    }

    /// Returns the verified principal authentication strength (`acr` and
    /// `amr`), when present on an interactive access token.
    #[must_use]
    pub const fn auth_strength(&self) -> Option<AuthStrength> {
        self.auth_strength
    }

    /// Returns the verified Authentication Context Class Reference (`acr`),
    /// when present on an interactive access token.
    #[must_use]
    pub const fn acr(&self) -> Option<Acr> {
        match self.auth_strength {
            Some(strength) => Some(strength.acr()),
            None => None,
        }
    }

    /// Returns the verified Authentication Methods References (`amr`), when
    /// present on an interactive access token.
    #[must_use]
    pub const fn amr(&self) -> Option<Amr> {
        match self.auth_strength {
            Some(strength) => Some(strength.amr()),
            None => None,
        }
    }

    /// Returns the verified sender confirmation claim (`cnf.jkt` or
    /// `cnf.x5t#S256`), when the access token is sender-constrained.
    #[must_use]
    pub fn confirmation(&self) -> Option<&ConfirmationClaim> {
        self.confirmation.as_ref()
    }

    /// Returns the verified DPoP confirmation key thumbprint (`cnf.jkt`), when
    /// the access token is DPoP-bound.
    #[must_use]
    pub fn cnf_jkt(&self) -> Option<&JwkThumbprint> {
        self.confirmation
            .as_ref()
            .and_then(ConfirmationClaim::dpop_jkt)
    }

    /// Returns the verified X.509 certificate SHA-256 thumbprint
    /// (`cnf.x5t#S256`), when the access token is mutual-TLS-bound.
    #[must_use]
    pub fn cert_thumbprint(&self) -> Option<&CertThumbprint> {
        self.confirmation
            .as_ref()
            .and_then(ConfirmationClaim::cert_thumbprint)
    }

    /// Returns the verified RFC 8693 delegation actor chain (`act`), when
    /// present.
    #[must_use]
    pub fn act(&self) -> Option<&ActorChain> {
        self.act.as_ref()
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

    /// Returns the verified signature algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Returns the verified signing key identifier (`kid`).
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }
}

/// Unforgeable witness proving that an OpenID Connect ID token passed full
/// OpenID Connect Core 1.0 section 3.1.3.7 validation.
///
/// # Security invariant
///
/// Every field is private and construction occurs only through
/// [`VerifiedIdToken::verify`]. Distinct at compile time from
/// [`VerifiedIdTokenHint`] and [`VerifiedAccessToken`], so an expired logout
/// hint or an `at+jwt` access token cannot satisfy a live ID token check.
///
/// ```compile_fail,E0308
/// # use carozo::{VerifiedIdToken, VerifiedIdTokenHint};
/// fn accept_live_id_token(_token: VerifiedIdToken) {}
/// fn misuse(hint: VerifiedIdTokenHint) {
///     // A logout hint witness cannot stand where a live ID token is required.
///     accept_live_id_token(hint);
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIdToken {
    issuer: Issuer,
    sub: PrincipalId,
    client_id: ClientIdentifier,
    azp: Option<ClientIdentifier>,
    iat: Timestamp,
    exp: Timestamp,
    auth_time: Option<Timestamp>,
    auth_strength: Option<AuthStrength>,
    nonce: Option<Nonce>,
    at_hash: Option<String>,
    algorithm: Algorithm,
    key_id: KeyId,
}

impl VerifiedIdToken {
    /// Verifies an OpenID Connect ID token against all mandatory OpenID Connect
    /// Core 1.0 section 3.1.3.7 rules.
    ///
    /// # Security invariant
    ///
    /// Rejects `typ == "at+jwt"` (preventing access-token substitution),
    /// verifies cryptographic signature against `keys`, checks exact `iss`,
    /// checks `aud` contains `expected_client` (and requires `azp ==
    /// expected_client` when `aud` has multiple entries or when `azp` is
    /// present), checks `now < exp`, checks exact constant-time `nonce` match
    /// when `expected_nonce` is supplied, and verifies `at_hash` in constant
    /// time when `expected_access_token` is supplied. If either `acr` or `amr`
    /// is present, both claims must identify one supported [`AuthStrength`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`TokenVerificationError`] when any check fails.
    pub fn verify(
        compact: &str,
        expected_issuer: &Issuer,
        expected_client: &ClientIdentifier,
        keys: &PublicKeySet,
        now: Timestamp,
        expected_nonce: Option<&Nonce>,
        expected_access_token: Option<&str>,
    ) -> Result<VerifiedIdToken, TokenVerificationError> {
        let env = verify_jws_envelope(compact, expected_issuer, keys)?;
        if matches!(env.typ.as_deref(), Some(ACCESS_TOKEN_TYPE))
            || env.typ.as_deref().is_some_and(|t| t != ID_TOKEN_TYPE)
        {
            return Err(TokenVerificationError::WrongTokenType);
        }
        if now.as_millis() >= env.exp.as_millis() {
            return Err(TokenVerificationError::Expired);
        }

        let sub = PrincipalId::parse(
            env.claims
                .get("sub")
                .and_then(Value::as_str)
                .ok_or(TokenVerificationError::MalformedClaims)?,
        )
        .map_err(|_| TokenVerificationError::MalformedClaims)?;

        let aud_list = parse_id_token_audiences(
            env.claims
                .get("aud")
                .ok_or(TokenVerificationError::AudienceMismatch)?,
        )?;
        if !aud_list
            .iter()
            .any(|entry| entry == expected_client.as_str())
        {
            return Err(TokenVerificationError::AudienceMismatch);
        }

        let azp = match env.claims.get("azp") {
            None => {
                if aud_list.len() > 1 {
                    return Err(TokenVerificationError::AuthorizedPartyMismatch);
                }
                None
            }
            Some(value) => {
                let raw = value
                    .as_str()
                    .ok_or(TokenVerificationError::AuthorizedPartyMismatch)?;
                let parsed = ClientIdentifier::parse_protocol(raw)
                    .map_err(|_| TokenVerificationError::AuthorizedPartyMismatch)?;
                if &parsed != expected_client {
                    return Err(TokenVerificationError::AuthorizedPartyMismatch);
                }
                Some(parsed)
            }
        };

        let auth_time = match env.claims.get("auth_time") {
            None => None,
            Some(value) => {
                let secs = value
                    .as_i64()
                    .ok_or(TokenVerificationError::MalformedClaims)?;
                Some(from_numeric_date(secs).ok_or(TokenVerificationError::MalformedClaims)?)
            }
        };

        let auth_strength = parse_auth_strength(&env.claims)?;

        let nonce = match env.claims.get("nonce") {
            None => None,
            Some(value) => {
                let raw = value
                    .as_str()
                    .ok_or(TokenVerificationError::MalformedClaims)?;
                Some(Nonce::parse(raw).map_err(|_| TokenVerificationError::MalformedClaims)?)
            }
        };
        if let Some(expected) = expected_nonce {
            match &nonce {
                Some(actual)
                    if bool::from(
                        actual
                            .as_str()
                            .as_bytes()
                            .ct_eq(expected.as_str().as_bytes()),
                    ) => {}
                _ => return Err(TokenVerificationError::NonceMismatch),
            }
        }

        let at_hash = match env.claims.get("at_hash") {
            None => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or(TokenVerificationError::MalformedClaims)?
                    .to_owned(),
            ),
        };
        if let Some(access_token) = expected_access_token {
            let expected_hash = compute_at_hash(env.algorithm, access_token);
            match &at_hash {
                Some(actual) if bool::from(actual.as_bytes().ct_eq(expected_hash.as_bytes())) => {}
                _ => return Err(TokenVerificationError::AccessTokenHashMismatch),
            }
        }

        Ok(VerifiedIdToken {
            issuer: expected_issuer.clone(),
            sub,
            client_id: expected_client.clone(),
            azp,
            iat: env.iat,
            exp: env.exp,
            auth_time,
            auth_strength,
            nonce,
            at_hash,
            algorithm: env.algorithm,
            key_id: env.key_id,
        })
    }

    /// Returns the verified issuer (`iss`).
    #[must_use]
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// Returns the verified principal subject (`sub`).
    #[must_use]
    pub fn subject(&self) -> &PrincipalId {
        &self.sub
    }

    /// Returns the verified relying party client identifier (`aud` / `azp`).
    #[must_use]
    pub fn client_id(&self) -> &ClientIdentifier {
        &self.client_id
    }

    /// Returns the authorized party (`azp`), when present.
    #[must_use]
    pub fn authorized_party(&self) -> Option<&ClientIdentifier> {
        self.azp.as_ref()
    }

    /// Returns the issuance instant (`iat`).
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.iat
    }

    /// Returns the expiry instant (`exp`).
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.exp
    }

    /// Returns the original authentication instant (`auth_time`), when present.
    #[must_use]
    pub const fn auth_time(&self) -> Option<Timestamp> {
        self.auth_time
    }

    /// Returns the verified authentication strength when the ID token
    /// contains a consistent `acr` and `amr` pair.
    #[must_use]
    pub const fn auth_strength(&self) -> Option<AuthStrength> {
        self.auth_strength
    }

    /// Returns the verified Authentication Context Class Reference (`acr`),
    /// when present.
    #[must_use]
    pub const fn acr(&self) -> Option<Acr> {
        match self.auth_strength {
            Some(strength) => Some(strength.acr()),
            None => None,
        }
    }

    /// Returns the verified Authentication Method References (`amr`), when
    /// present.
    #[must_use]
    pub const fn amr(&self) -> Option<Amr> {
        match self.auth_strength {
            Some(strength) => Some(strength.amr()),
            None => None,
        }
    }

    /// Returns the verified `nonce`, when present.
    #[must_use]
    pub fn nonce(&self) -> Option<&Nonce> {
        self.nonce.as_ref()
    }

    /// Returns the verified `at_hash`, when present.
    #[must_use]
    pub fn access_token_hash(&self) -> Option<&str> {
        self.at_hash.as_deref()
    }

    /// Returns the verified signature algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Returns the verified signing key identifier (`kid`).
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }
}

/// Unforgeable witness for an OP-issued `id_token_hint` submitted to
/// `/oauth2/session/end` (OpenID Connect RP-Initiated Logout 1.0 section 2).
///
/// # Security invariant
///
/// Accepts expired OP-issued ID tokens per RP-Initiated Logout section 2, while
/// strictly enforcing signature validity, forbidden header rejection,
/// `typ != "at+jwt"`, exact `iss` match, and valid `sub` and `aud`/`azp`.
/// Distinct at compile time from [`VerifiedIdToken`], so an expired logout hint
/// can never satisfy a live authentication check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIdTokenHint {
    sub: PrincipalId,
    client_id: ClientIdentifier,
    iat: Timestamp,
    exp: Timestamp,
    algorithm: Algorithm,
    key_id: KeyId,
}

impl VerifiedIdTokenHint {
    /// Verifies an `id_token_hint` issued by `expected_issuer` against `keys`,
    /// permitting expired tokens per RP-Initiated Logout 1.0 section 2.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TokenVerificationError`] when the signature, header, token
    /// type, issuer, subject, or client audience fails verification.
    pub fn verify(
        compact: &str,
        expected_issuer: &Issuer,
        keys: &PublicKeySet,
    ) -> Result<VerifiedIdTokenHint, TokenVerificationError> {
        let env = verify_jws_envelope(compact, expected_issuer, keys)?;
        if matches!(env.typ.as_deref(), Some(ACCESS_TOKEN_TYPE))
            || env.typ.as_deref().is_some_and(|t| t != ID_TOKEN_TYPE)
        {
            return Err(TokenVerificationError::WrongTokenType);
        }

        let sub = PrincipalId::parse(
            env.claims
                .get("sub")
                .and_then(Value::as_str)
                .ok_or(TokenVerificationError::MalformedClaims)?,
        )
        .map_err(|_| TokenVerificationError::MalformedClaims)?;

        let aud_list = parse_id_token_audiences(
            env.claims
                .get("aud")
                .ok_or(TokenVerificationError::AudienceMismatch)?,
        )?;
        let client_raw = if let Some(azp_val) = env.claims.get("azp") {
            let azp_str = azp_val
                .as_str()
                .ok_or(TokenVerificationError::AuthorizedPartyMismatch)?;
            if !aud_list.iter().any(|entry| entry == azp_str) {
                return Err(TokenVerificationError::AuthorizedPartyMismatch);
            }
            azp_str
        } else if aud_list.len() == 1 {
            aud_list[0].as_str()
        } else {
            return Err(TokenVerificationError::AuthorizedPartyMismatch);
        };
        let client_id = ClientIdentifier::parse_protocol(client_raw)
            .map_err(|_| TokenVerificationError::AudienceMismatch)?;

        Ok(VerifiedIdTokenHint {
            sub,
            client_id,
            iat: env.iat,
            exp: env.exp,
            algorithm: env.algorithm,
            key_id: env.key_id,
        })
    }

    /// Returns the verified subject (`sub`) of the logout hint.
    #[must_use]
    pub fn subject(&self) -> &PrincipalId {
        &self.sub
    }

    /// Returns the verified relying party (`aud` / `azp`) of the logout hint.
    #[must_use]
    pub fn client_id(&self) -> &ClientIdentifier {
        &self.client_id
    }

    /// Returns the issuance instant (`iat`).
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.iat
    }

    /// Returns the expiry instant (`exp`), which can lie in the past.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.exp
    }

    /// Returns the verified signature algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Returns the verified signing key identifier (`kid`).
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }
}
