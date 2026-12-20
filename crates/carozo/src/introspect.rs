//! The OAuth 2.0 token introspection endpoint (RFC 7662).
//!
//! Authenticated confidential clients and protected resources submit an access
//! token or a refresh token to query its current active state and metadata.
//!
//! # Security invariant
//!
//! Unauthenticated requests and public clients are always refused with
//! `invalid_client` (HTTP 401 with `WWW-Authenticate: Basic`), preventing
//! anonymous token scanning per RFC 7662 sections 2.1 and 4. A confidential
//! caller receives active metadata only for tokens issued to its own
//! `client_id` or carrying an audience matching its configured
//! `introspect_audiences`. Revoked, rotated, expired, tampered, unknown, and
//! unauthorized tokens all serialize to exact `{"active":false}` with zero
//! extra members.

use serde::Serialize;
use serde_json::Value;

use crate::audience::Audience;
use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::authorization_details::AuthorizationDetails;
use crate::caps::{ClientAuthCaps, TokenValidationCaps};
use crate::client::{Client, ClientIdentifier};
use crate::client_auth::{self, AuthPolicy, ClientAuthOutcome};
use crate::digest::TokenHash;
use crate::entropy::{RefreshToken, TokenId};
use crate::fault::Fault;
use crate::grant::{ActorChain, TokenKind, TokenLookup, TokenSubject};
use crate::issuer::Issuer;
use crate::jwt;
use crate::key::JwkThumbprint;
use crate::mfa::{Acr, Amr, AuthStrength};
use crate::mtls::{CertThumbprint, ConfirmationClaim};
use crate::outcome::{ErrorCode, ProtocolError};
use crate::revoke::{HINT_REFRESH_TOKEN, TOKEN_FIELD, TOKEN_TYPE_HINT_FIELD};
use crate::scope::Scope;
use crate::time::{Timestamp, to_numeric_date};
use crate::token::{TOKEN_TYPE_BEARER, TOKEN_TYPE_DPOP};
use crate::wire::Form;

/// The denial returned when a required parameter is absent or malformed.
const INVALID_REQUEST: ProtocolError = ProtocolError::new(ErrorCode::InvalidRequest);

/// The RFC 7662 section 2.2 metadata returned for an active token.
///
/// # Security invariant
///
/// Every field is a validated domain type derived from cryptographically
/// verified claims or stored grant state, never from unvalidated request text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveTokenInfo {
    scope: Scope,
    authorization_details: Option<AuthorizationDetails>,
    client_id: ClientIdentifier,
    token_type: Option<&'static str>,
    exp: Timestamp,
    iat: Timestamp,
    auth_time: Option<Timestamp>,
    auth_strength: Option<AuthStrength>,
    sub: TokenSubject,
    aud: Audience,
    iss: Issuer,
    jti: Option<TokenId>,
    confirmation: Option<ConfirmationClaim>,
    act: Option<ActorChain>,
}

impl ActiveTokenInfo {
    /// Returns the granted scope set of the token.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Returns the RFC 9396 rich authorization details of the token, when
    /// present.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.authorization_details.as_ref()
    }

    /// Returns the identifier of the client to which the token was issued.
    #[must_use]
    pub fn client_id(&self) -> &ClientIdentifier {
        &self.client_id
    }

    /// Returns the token type (`"Bearer"` or `"DPoP"` for access tokens, `None`
    /// for opaque refresh tokens).
    #[must_use]
    pub const fn token_type(&self) -> Option<&'static str> {
        self.token_type
    }

    /// Returns the token expiration timestamp.
    #[must_use]
    pub const fn exp(&self) -> Timestamp {
        self.exp
    }

    /// Returns the token issuance timestamp.
    #[must_use]
    pub const fn iat(&self) -> Timestamp {
        self.iat
    }

    /// Returns the original principal authentication instant (`auth_time`),
    /// when present on an interactive token.
    #[must_use]
    pub const fn auth_time(&self) -> Option<Timestamp> {
        self.auth_time
    }

    /// Returns the principal authentication strength (`acr` and `amr`), when
    /// present on an interactive token.
    #[must_use]
    pub const fn auth_strength(&self) -> Option<AuthStrength> {
        self.auth_strength
    }

    /// Returns the Authentication Context Class Reference (`acr`), when
    /// present on an interactive token.
    #[must_use]
    pub const fn acr(&self) -> Option<Acr> {
        match self.auth_strength {
            Some(strength) => Some(strength.acr()),
            None => None,
        }
    }

    /// Returns the Authentication Methods References (`amr`), when present on
    /// an interactive token.
    #[must_use]
    pub const fn amr(&self) -> Option<Amr> {
        match self.auth_strength {
            Some(strength) => Some(strength.amr()),
            None => None,
        }
    }

    /// Returns the token subject identifier (principal, service-account
    /// client, or federated workload).
    #[must_use]
    pub fn sub(&self) -> &TokenSubject {
        &self.sub
    }

    /// Returns the intended audience of the token.
    #[must_use]
    pub fn aud(&self) -> &Audience {
        &self.aud
    }

    /// Returns the issuer identifier.
    #[must_use]
    pub fn iss(&self) -> &Issuer {
        &self.iss
    }

    /// Returns the unique token identifier (`jti`) for JWT access tokens.
    #[must_use]
    pub fn jti(&self) -> Option<&TokenId> {
        self.jti.as_ref()
    }

    /// Returns the sender confirmation claim (`cnf.jkt` or `cnf.x5t#S256`),
    /// when the active token is sender-constrained.
    #[must_use]
    pub fn confirmation(&self) -> Option<&ConfirmationClaim> {
        self.confirmation.as_ref()
    }

    /// Returns the RFC 9449 section 6.2 DPoP confirmation key thumbprint
    /// (`cnf.jkt`), when the active token is DPoP-bound.
    #[must_use]
    pub fn cnf_jkt(&self) -> Option<&JwkThumbprint> {
        self.confirmation
            .as_ref()
            .and_then(ConfirmationClaim::dpop_jkt)
    }

    /// Returns the RFC 8705 section 3.2 X.509 certificate SHA-256 thumbprint
    /// (`cnf.x5t#S256`), when the active token is mutual-TLS-bound.
    #[must_use]
    pub fn cert_thumbprint(&self) -> Option<&CertThumbprint> {
        self.confirmation
            .as_ref()
            .and_then(ConfirmationClaim::cert_thumbprint)
    }

    /// Returns the RFC 8693 delegation actor chain (`act`), when present.
    #[must_use]
    pub fn act(&self) -> Option<&ActorChain> {
        self.act.as_ref()
    }
}

/// The closed RFC 7662 section 2.2 introspection response.
///
/// # Security invariant
///
/// [`IntrospectionResponse::Inactive`] carries zero metadata fields, so
/// [`IntrospectionResponse::to_json`] always serializes it to the exact 16-byte
/// document `{"active":false}` without leaking scope, subject, expiry, or
/// revocation reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntrospectionResponse {
    /// The token is inactive, expired, revoked, rotated, malformed, unknown,
    /// or not authorized for the calling client.
    Inactive,
    /// The token is currently active and authorized for the calling client.
    Active(Box<ActiveTokenInfo>),
}

impl IntrospectionResponse {
    /// Reports whether the response indicates an active token.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self, IntrospectionResponse::Active(_))
    }

    /// Serializes this response into its RFC 7662 JSON representation.
    ///
    /// # Security invariant
    ///
    /// Inactive responses produce exact `{"active":false}` with zero additional
    /// members. Active responses emit only RFC 7662 section 2.2 registered
    /// fields from validated domain types.
    #[must_use]
    pub fn to_json(&self) -> String {
        match self {
            IntrospectionResponse::Inactive => String::from("{\"active\":false}"),
            IntrospectionResponse::Active(info) => {
                let aud_entries: Vec<&str> = info.aud.entries().collect();
                let aud = match aud_entries.as_slice() {
                    [one] => AudienceWire::One(one),
                    _ => AudienceWire::Many(aud_entries),
                };
                let wire = ActiveWire {
                    active: true,
                    scope: (!info.scope.is_empty()).then(|| info.scope.to_string()),
                    authorization_details: info
                        .authorization_details
                        .as_ref()
                        .map(AuthorizationDetails::to_json_value),
                    client_id: info.client_id.as_str(),
                    token_type: info.token_type,
                    exp: to_numeric_date(info.exp),
                    iat: to_numeric_date(info.iat),
                    auth_time: info.auth_time.map(to_numeric_date),
                    acr: info.auth_strength.map(|strength| strength.acr().as_str()),
                    amr: info.auth_strength.map(|strength| strength.amr().as_strs()),
                    sub: info.sub.as_str(),
                    aud,
                    iss: info.iss.as_str(),
                    jti: info.jti.as_ref().map(TokenId::encode),
                    cnf: info.confirmation.as_ref().map(|cnf| match cnf {
                        ConfirmationClaim::DpopJkt(jkt) => {
                            ConfirmationWire::Dpop { jkt: jkt.as_str() }
                        }
                        ConfirmationClaim::CertThumbprint(thumbprint) => ConfirmationWire::Mtls {
                            x5t_s256: thumbprint.encode(),
                        },
                    }),
                    act: info.act.as_ref(),
                };
                serde_json::to_string(&wire).expect("a fixed introspection structure serializes")
            }
        }
    }
}

/// Wire projection of `cnf` matching RFC 9449 section 6.2 and RFC 8705
/// section 3.2.
#[derive(Serialize)]
#[serde(untagged)]
enum ConfirmationWire<'a> {
    Dpop {
        jkt: &'a str,
    },
    Mtls {
        #[serde(rename = "x5t#S256")]
        x5t_s256: String,
    },
}

/// Wire projection of `aud` matching RFC 7519 and RFC 7662.
#[derive(Serialize)]
#[serde(untagged)]
enum AudienceWire<'a> {
    One(&'a str),
    Many(Vec<&'a str>),
}

/// Wire projection of an active RFC 7662 section 2.2 introspection response.
#[derive(Serialize)]
struct ActiveWire<'a> {
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_details: Option<Value>,
    client_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_type: Option<&'static str>,
    exp: i64,
    iat: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acr: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    amr: Option<Vec<&'static str>>,
    sub: &'a str,
    aud: AudienceWire<'a>,
    iss: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    jti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cnf: Option<ConfirmationWire<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    act: Option<&'a ActorChain>,
}

/// Introspects an access token or refresh token for an authenticated
/// confidential caller.
///
/// # Security invariant
///
/// Requires confidential HTTP Basic authentication (`AuthPolicy::ConfidentialOnly`),
/// checks signature, time bounds, grant revocation state, and
/// [`Client::can_introspect`] authorization, and returns exact
/// [`IntrospectionResponse::Inactive`] for every inactive or unauthorized
/// token. Always emits [`AuditEvent::TokenIntrospected`] without recording raw
/// token text.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with `client_lookup`, `grants`,
/// `replay_store`, or `key_directory` when the corresponding capability cannot
/// be reached.
pub async fn introspect(
    caps: &TokenValidationCaps<'_>,
    auth_header: Option<&str>,
    body: &str,
) -> Result<Decision<IntrospectionResponse>, Fault> {
    let form = match Form::parse(body) {
        Ok(form) => form,
        Err(_) => return Ok(Decision::denied(INVALID_REQUEST, AuditTrail::empty())),
    };
    let mut audit = AuditTrail::empty();

    let auth_caps = ClientAuthCaps {
        now: caps.now,
        issuer: caps.issuer,
        clients: caps.clients,
        client_metadata: caps.client_metadata,
        replay: caps.replay,
        presented_cert: caps.presented_cert,
    };
    let caller = match client_auth::authenticate(
        &auth_caps,
        auth_header,
        &form,
        AuthPolicy::ConfidentialOnly,
        &mut audit,
    )
    .await?
    {
        ClientAuthOutcome::Authenticated(client) => client,
        ClientAuthOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
    };

    let Some(raw_token) = form.value(TOKEN_FIELD) else {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };

    let hint_is_refresh = form.value(TOKEN_TYPE_HINT_FIELD) == Some(HINT_REFRESH_TOKEN);
    let active = if hint_is_refresh {
        match introspect_refresh(caps, &caller, raw_token).await? {
            Some(info) => Some(info),
            None => introspect_access(caps, &caller, raw_token).await?,
        }
    } else {
        match introspect_access(caps, &caller, raw_token).await? {
            Some(info) => Some(info),
            None => introspect_refresh(caps, &caller, raw_token).await?,
        }
    };

    let response = match active {
        Some(info) => IntrospectionResponse::Active(Box::new(info)),
        None => IntrospectionResponse::Inactive,
    };
    audit.push(AuditEvent::token_introspected(
        response.is_active(),
        caller.id(),
    ));
    Ok(Decision::granted(response, audit))
}

/// Checks whether `raw_token` is an active ES256 `at+jwt` access token that
/// `caller` is authorized to introspect.
async fn introspect_access(
    caps: &TokenValidationCaps<'_>,
    caller: &Client,
    raw_token: &str,
) -> Result<Option<ActiveTokenInfo>, Fault> {
    if !raw_token.contains('.') {
        return Ok(None);
    }
    let keys = caps
        .keys
        .keys()
        .await
        .map_err(|_| Fault::unavailable("key_directory"))?;
    let Ok(token) = jwt::VerifiedAccessToken::verify(raw_token, caps.issuer, &keys, caps.now)
    else {
        return Ok(None);
    };
    if caps.now.as_millis() < token.issued_at().as_millis() {
        return Ok(None);
    }
    let record = match caps
        .grants
        .resolve(TokenHash::from_token_id(token.jti()))
        .await
        .map_err(|_| Fault::unavailable("grants"))?
    {
        TokenLookup::Active(record) => record,
        TokenLookup::Unknown | TokenLookup::Inactive { .. } => return Ok(None),
    };
    if record.kind() != TokenKind::Access
        || !record.is_live_at(caps.now)
        || record.client() != token.client_id()
        || record.subject().as_str() != token.subject()
        || record.confirmation() != token.confirmation()
    {
        return Ok(None);
    }
    if !caller.can_introspect(token.client_id(), token.audience()) {
        return Ok(None);
    }

    let confirmation = token.confirmation().cloned();
    let token_type = if matches!(confirmation, Some(ConfirmationClaim::DpopJkt(_))) {
        TOKEN_TYPE_DPOP
    } else {
        TOKEN_TYPE_BEARER
    };

    Ok(Some(ActiveTokenInfo {
        scope: token.scope().clone(),
        authorization_details: token.authorization_details().cloned(),
        client_id: token.client_id().clone(),
        token_type: Some(token_type),
        exp: token.expires_at(),
        iat: token.issued_at(),
        auth_time: token.auth_time(),
        auth_strength: token.auth_strength(),
        sub: record.subject().clone(),
        aud: token.audience().clone(),
        iss: caps.issuer.clone(),
        jti: Some(*token.jti()),
        confirmation,
        act: token.act().cloned(),
    }))
}

/// Checks whether `raw_token` is an active rotating refresh token that
/// `caller` is authorized to introspect.
async fn introspect_refresh(
    caps: &TokenValidationCaps<'_>,
    caller: &Client,
    raw_token: &str,
) -> Result<Option<ActiveTokenInfo>, Fault> {
    let Ok(refresh) = RefreshToken::parse(raw_token) else {
        return Ok(None);
    };
    let record = match caps
        .grants
        .resolve(TokenHash::from_refresh_token(&refresh))
        .await
        .map_err(|_| Fault::unavailable("grants"))?
    {
        TokenLookup::Active(record) => record,
        TokenLookup::Unknown | TokenLookup::Inactive { .. } => return Ok(None),
    };
    if record.kind() != TokenKind::Refresh || !record.is_live_at(caps.now) {
        return Ok(None);
    }
    if !caller.can_introspect(record.client(), record.audience()) {
        return Ok(None);
    }

    Ok(Some(ActiveTokenInfo {
        scope: record.scopes().clone(),
        authorization_details: record.authorization_details().cloned(),
        client_id: record.client().clone(),
        token_type: None,
        exp: record.expires_at(),
        iat: record.issued_at(),
        auth_time: record.auth_time(),
        auth_strength: record.auth_strength(),
        sub: record.subject().clone(),
        aud: record.audience().clone(),
        iss: caps.issuer.clone(),
        jti: None,
        confirmation: record.confirmation().cloned(),
        act: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caps::{FederationCaps, TokenCaps};
    use crate::client::{ClientAuth, ClientId, ClientSecretHash, ClientSpec, ClientType};
    use crate::digest::CodeHash;
    use crate::entropy::{AuthorizationCode, Entropy, IDENTIFIER_LENGTH};
    use crate::grant::{CodeBinding, Consent, Grant, GrantId};
    use crate::key::{KeyId, PublicKey, PublicKeySet};
    use crate::port::{Creation, Grants as _, PortFuture, Signer};
    use crate::principal::PrincipalId;
    use crate::redirect::RegisteredRedirects;
    use crate::revoke;
    use crate::session::Challenge;
    use crate::signature::{Signature, SigningInput};
    use crate::test_support::{
        FixtureClients, FixtureExternalKeys, FixtureGrants, FixtureKeys, FixtureQuotaLimiter,
        FixtureTrustedIssuers, SequenceSource, block_on, default_policy,
    };
    use crate::time::Lifetime;
    use crate::token::{self, TokenOutcome, TokenResponse};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    const NOW: i64 = 1_700_000_000_000;
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const CONF_SECRET: &str = "introspect-confidential-secret";
    const OTHER_SECRET: &str = "other-confidential-secret";

    struct TestSigner(carozo_crypto::Es256SigningKey);

    impl Signer for TestSigner {
        fn sign(&self, _key: KeyId, input: SigningInput) -> PortFuture<'_, Signature> {
            let sig = self.0.sign(input.as_bytes());
            Box::pin(async move { Ok(Signature::from_bytes(sig)) })
        }
    }

    fn basic(id: &str, secret: &str) -> String {
        format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
    }

    fn setup() -> (
        Issuer,
        KeyId,
        FixtureClients,
        FixtureGrants,
        FixtureKeys,
        TestSigner,
        SequenceSource,
    ) {
        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let key_id = KeyId::parse("2026-11-signing").unwrap();
        let signing = carozo_crypto::Es256SigningKey::from_scalar([17u8; 32]).unwrap();
        let (x, y) = signing.public_key().coordinates();
        let keys = FixtureKeys::published(PublicKeySet::single(
            PublicKey::es256(key_id.clone(), x, y).unwrap(),
        ));

        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let scope = Scope::parse("example:read").unwrap();
        let api_a = Audience::parse(&["https://api.example.test"]).unwrap();
        let api_b = Audience::parse(&["https://other-api.example.test"]).unwrap();

        let public = Client::new(
            ClientId::parse("public-app").unwrap(),
            redirects.clone(),
            scope.clone(),
            api_a.clone(),
        );
        let mut rs_a_spec = ClientSpec::interactive(
            ClientId::parse("rs-a").unwrap(),
            redirects.clone(),
            scope.clone(),
            api_a.clone(),
        );
        rs_a_spec.auth =
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(CONF_SECRET.as_bytes()));
        rs_a_spec.introspect_audiences = Some(api_a);
        let rs_a = Client::build(rs_a_spec).unwrap();

        let mut rs_b_spec = ClientSpec::interactive(
            ClientId::parse("rs-b").unwrap(),
            redirects,
            scope,
            api_b.clone(),
        );
        rs_b_spec.auth =
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(OTHER_SECRET.as_bytes()));
        rs_b_spec.introspect_audiences = Some(api_b);
        let rs_b = Client::build(rs_b_spec).unwrap();

        (
            issuer,
            key_id,
            FixtureClients::new(vec![public, rs_a, rs_b]),
            FixtureGrants::new(),
            keys,
            TestSigner(signing),
            SequenceSource::default(),
        )
    }

    fn issue_public_tokens(
        issuer: &Issuer,
        key_id: &KeyId,
        clients: &FixtureClients,
        grants: &FixtureGrants,
        signer: &TestSigner,
        source: &SequenceSource,
    ) -> TokenResponse {
        let entropy = Entropy::new(source);
        let code: AuthorizationCode = entropy.authorization_code().unwrap();
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let grant = Grant::new(
            GrantId::new([31u8; IDENTIFIER_LENGTH]),
            Consent::new(
                ClientIdentifier::parse_protocol("public-app").unwrap(),
                PrincipalId::parse("demo").unwrap(),
                crate::authorization_details::GrantedPermissions::from_scope(
                    Scope::parse("example:read").unwrap(),
                )
                .unwrap(),
                Audience::parse(&["https://api.example.test"]).unwrap(),
            ),
            CodeHash::from_code(&code),
            CodeBinding::new(
                Challenge::parse(CHALLENGE).unwrap(),
                redirects.matches("https://client.example/cb").unwrap(),
            ),
            Timestamp::from_millis(NOW),
            Timestamp::from_millis(NOW)
                .checked_add(Lifetime::from_millis(600_000))
                .unwrap(),
        );
        assert_eq!(block_on(grants.create(grant)).unwrap(), Creation::Created);

        let policy = default_policy();
        let active_key =
            crate::key::ActiveSigningKey::new(key_id.clone(), crate::key::Algorithm::Es256);
        let nonce_key = crate::dpop::DpopNonceKey::from_bytes([0x42_u8; 32]);
        let key_dir = FixtureKeys::unavailable();
        let trusted_issuers = FixtureTrustedIssuers::empty();
        let external_keys = FixtureExternalKeys::empty();
        let quota = FixtureQuotaLimiter::new();
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = TokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer,
            clients,
            client_metadata: &client_metadata,
            grants,
            replay: grants,
            signer,
            key: &active_key,
            federation: FederationCaps {
                keys: &key_dir,
                trusted_issuers: &trusted_issuers,
                external_keys: &external_keys,
            },
            quota: &quota,
            entropy,
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };
        let body = format!(
            "grant_type=authorization_code&code={}&client_id=public-app\
             &redirect_uri=https://client.example/cb&code_verifier={VERIFIER}",
            code.encode().as_str()
        );
        block_on(token::exchange(&caps, None, None, &body))
            .unwrap()
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .unwrap()
    }

    #[test]
    fn introspect_validates_active_tokens_enforces_audience_and_observes_revocation() {
        let (issuer, key_id, clients, grants, keys, signer, source) = setup();
        let tokens = issue_public_tokens(&issuer, &key_id, &clients, &grants, &signer, &source);
        let at = tokens.access_token().as_str();
        let rt = tokens.refresh_token().unwrap().encode();

        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = TokenValidationCaps {
            now: Timestamp::from_millis(NOW),
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            grants: &grants,
            replay: &grants,
            keys: &keys,
            presented_cert: None,
        };

        // Public or unauthenticated callers are denied with 401 invalid_client.
        let unauth = block_on(introspect(
            &caps,
            None,
            &format!("client_id=public-app&token={at}"),
        ))
        .unwrap();
        assert_eq!(
            unauth.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidClient)
        );

        // Authorized resource server (`rs-a` has `https://api.example.test`) sees active JWT.
        let active_at = block_on(introspect(
            &caps,
            Some(&basic("rs-a", CONF_SECRET)),
            &format!("token={at}"),
        ))
        .unwrap();
        assert!(
            active_at
                .audit
                .events()
                .contains(&AuditEvent::token_introspected(
                    true,
                    &ClientIdentifier::parse_protocol("rs-a").unwrap()
                ))
        );
        let response = active_at.outcome.granted().unwrap();
        assert!(response.is_active());
        let json: serde_json::Value = serde_json::from_str(&response.to_json()).unwrap();
        assert_eq!(json["active"], true);
        assert_eq!(json["scope"], "example:read");
        assert_eq!(json["client_id"], "public-app");
        assert_eq!(json["token_type"], "Bearer");
        assert_eq!(json["sub"], "demo");
        assert_eq!(json["aud"], "https://api.example.test");
        assert_eq!(json["iss"], "https://issuer.example");
        assert!(json["jti"].is_string());

        // Authorized caller also introspects the refresh token.
        let active_rt = block_on(introspect(
            &caps,
            Some(&basic("rs-a", CONF_SECRET)),
            &format!("token={}&token_type_hint=refresh_token", rt.as_str()),
        ))
        .unwrap()
        .outcome
        .granted()
        .unwrap();
        let rt_json: serde_json::Value = serde_json::from_str(&active_rt.to_json()).unwrap();
        assert_eq!(rt_json["active"], true);
        assert_eq!(rt_json["client_id"], "public-app");
        assert!(rt_json.get("token_type").is_none());
        assert!(rt_json.get("jti").is_none());

        // Unauthorized resource server (`rs-b` for another audience) gets exact `{"active":false}`.
        let unauth_aud = block_on(introspect(
            &caps,
            Some(&basic("rs-b", OTHER_SECRET)),
            &format!("token={at}"),
        ))
        .unwrap()
        .outcome
        .granted()
        .unwrap();
        assert_eq!(unauth_aud.to_json(), "{\"active\":false}");

        // Expired timestamp returns exact `{"active":false}`.
        let expired_caps = TokenValidationCaps {
            now: Timestamp::from_millis(NOW + 900_000),
            ..caps
        };
        let expired = block_on(introspect(
            &expired_caps,
            Some(&basic("rs-a", CONF_SECRET)),
            &format!("token={at}"),
        ))
        .unwrap()
        .outcome
        .granted()
        .unwrap();
        assert_eq!(expired.to_json(), "{\"active\":false}");

        // After revocation, both access token and refresh token immediately report `{"active":false}`.
        assert!(
            block_on(revoke::revoke(
                &caps,
                None,
                &format!("client_id=public-app&token={}", rt.as_str())
            ))
            .unwrap()
            .outcome
            .is_granted()
        );

        for token_str in [at, rt.as_str()] {
            let after = block_on(introspect(
                &caps,
                Some(&basic("rs-a", CONF_SECRET)),
                &format!("token={token_str}"),
            ))
            .unwrap()
            .outcome
            .granted()
            .unwrap();
            assert_eq!(after.to_json(), "{\"active\":false}");
        }
    }
}
