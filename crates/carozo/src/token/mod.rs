//! The token endpoint: authorization-code exchange, refresh-token rotation,
//! and the access and refresh tokens they mint.
//!
//! This module serves both `grant_type=authorization_code` (RFC 6749 section
//! 4.1.3 and RFC 7636 section 4.6) and `grant_type=refresh_token` (RFC 6749
//! section 6 and RFC 9700 section 4.14.2).
//!
//! # Security invariant
//!
//! Every request authenticates its calling client before touching any grant:
//! confidential clients must present valid HTTP `Authorization: Basic`
//! credentials verified in constant time, and public clients identify
//! themselves with `client_id`. Replaying a consumed authorization code or a
//! rotated refresh token revokes the entire owning grant atomically. Every
//! issued access token carries a freshly minted per-token `jti` recorded as a
//! domain-separated [`TokenHash`] inside the grant store. On
//! `authorization_code` exchanges, the access token and any identifier token
//! are signed before `Grants::issue` commits so a transient signer outage
//! leaves issuance uncommitted.

use core::fmt;

use zeroize::Zeroize;

use crate::audience::Audience;
use crate::audit::{AuditEvent, AuditTrail, Decision, RevocationReason};
use crate::authorization_details::{
    AUTHORIZATION_DETAILS_FIELD, AuthorizationDetails, GrantedPermissions,
};
use crate::caps::{CoreTokenCaps, TokenCaps};
use crate::client::{Client, ClientAuth};
use crate::client_auth::{self, AuthPolicy, ClientAuthOutcome};
use crate::client_credentials::{self, GRANT_TYPE_CLIENT_CREDENTIALS};
use crate::digest::{CodeHash, TokenHash};
use crate::dpop::{
    AsDpopOutcome, DpopHttpMethod, DpopNonce, DpopVerificationContext, verify_and_consume_as_proof,
};
use crate::entropy::{AuthorizationCode, RefreshToken, TokenId};
use crate::fault::Fault;
use crate::grant::{
    ActorChain, ClientTokenGrant, GrantId, Issuance, IssuedRefreshToken, IssuedTokens,
    NonInteractiveGrantKind, Redemption, Rotation, RotationRequest, TokenKind, TokenLookup,
    TokenSubject,
};
use crate::issuer::Endpoint;
use crate::jwt::{self, AccessTokenClaims, IdTokenClaims};
use crate::jwt_bearer::{self, GRANT_TYPE_JWT_BEARER};
use crate::mfa::AuthStrength;
use crate::mtls::ConfirmationClaim;
use crate::outcome::{ErrorCode, ProtocolError};
use crate::port::{Creation, QuotaOutcome};
use crate::principal::PrincipalId;
use crate::scope::Scope;
use crate::session::{Challenge, CodeVerifier};
use crate::signature::SigningInput;
use crate::time::{Lifetime, Timestamp};
use crate::token_exchange::{self, GRANT_TYPE_TOKEN_EXCHANGE};
use crate::wire::{Form, WireError};

/// The form field that names the grant type.
///
/// RFC 6749 section 4.1.3 and section 6 define the parameter.
pub const GRANT_TYPE_FIELD: &str = "grant_type";

/// The form field that carries the authorization code.
///
/// RFC 6749 section 4.1.3 defines the parameter as the value that the
/// authorization response delivered.
pub const CODE_FIELD: &str = "code";

/// The form field that carries the client identifier.
///
/// RFC 6749 section 4.1.3 requires the parameter when a public client does not
/// authenticate through HTTP Basic.
pub const CLIENT_ID_FIELD: &str = "client_id";

/// The form field that carries the proof-key verifier.
///
/// RFC 7636 section 4.5 defines the parameter, and section 4.6 defines the
/// comparison that this module performs.
pub const CODE_VERIFIER_FIELD: &str = "code_verifier";

/// The form field that carries the redirect value.
///
/// RFC 6749 section 4.1.3 defines the parameter and requires the value to equal
/// the one that the authorization request carried.
pub const REDIRECT_URI_FIELD: &str = "redirect_uri";

/// The form field that carries the refresh token on a refresh request.
///
/// RFC 6749 section 6 defines the parameter.
pub const REFRESH_TOKEN_FIELD: &str = "refresh_token";

/// The form field that carries an optional narrowed scope set on a refresh
/// request.
///
/// RFC 6749 section 6 permits requesting a subset of the originally granted
/// scope set.
pub const SCOPE_FIELD: &str = "scope";

/// The form and query field that carries an RFC 8707 resource indicator URI.
pub const RESOURCE_FIELD: &str = "resource";

/// The form field that carries an RFC 8693 logical target audience.
pub(crate) const AUDIENCE_FIELD: &str = "audience";

/// The grant type for exchanging an authorization code.
pub(crate) const GRANT_TYPE_AUTHORIZATION_CODE: &str = "authorization_code";

/// The grant type for rotating a refresh token.
pub(crate) const GRANT_TYPE_REFRESH_TOKEN: &str = "refresh_token";

/// The token type that RFC 6749 section 5.1 requires and section 7.1 defines.
///
/// RFC 6750 section 2.1 fixes the value as case insensitive, and this build
/// writes the canonical spelling.
pub const TOKEN_TYPE_BEARER: &str = "Bearer";

/// The token type that RFC 9449 section 5 defines for sender-constrained DPoP
/// access tokens.
pub const TOKEN_TYPE_DPOP: &str = "DPoP";

/// The RFC 8693 section 2.2.1 sentinel `token_type` returned when an issued
/// security token (such as an ID-JAG) is not a resource-access credential.
pub const TOKEN_TYPE_NA: &str = "N_A";

/// Closed token scheme reported in [`TokenResponse::token_type`].
///
/// # Security invariant
///
/// Restricts `token_type` values to `"Bearer"`, `"DPoP"`, and `"N_A"` so an
/// adapter cannot emit an unregistered token scheme.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum TokenType {
    /// Unbound RFC 6750 bearer token (`"Bearer"`).
    Bearer,
    /// Sender-constrained RFC 9449 DPoP token (`"DPoP"`).
    Dpop,
    /// Non-access security token such as an ID-JAG (`"N_A"`).
    Na,
}

impl TokenType {
    /// Returns the canonical wire spelling for this token type.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            TokenType::Bearer => TOKEN_TYPE_BEARER,
            TokenType::Dpop => TOKEN_TYPE_DPOP,
            TokenType::Na => TOKEN_TYPE_NA,
        }
    }
}

/// The denial that a malformed or incomplete request produces.
const INVALID_REQUEST: ProtocolError = ProtocolError::new(ErrorCode::InvalidRequest);

/// The denial that an unusable code or refresh token produces.
const INVALID_GRANT: ProtocolError = ProtocolError::new(ErrorCode::InvalidGrant);

/// The denial that an invalid or excessive refresh scope produces.
const INVALID_SCOPE: ProtocolError = ProtocolError::new(ErrorCode::InvalidScope);

/// The denial that another grant type produces.
const UNSUPPORTED_GRANT_TYPE: ProtocolError = ProtocolError::new(ErrorCode::UnsupportedGrantType);

/// The denial that a grant type not enabled for the calling client produces.
const UNAUTHORIZED_CLIENT: ProtocolError = ProtocolError::new(ErrorCode::UnauthorizedClient);

/// The denial that a missing, malformed, replayed, or mismatched DPoP proof
/// produces.
const INVALID_DPOP_PROOF: ProtocolError = ProtocolError::new(ErrorCode::InvalidDpopProof);

/// The denial that a malformed or unauthorized RFC 8707 `resource` or RFC 8693
/// `audience` target produces.
const INVALID_TARGET: ProtocolError = ProtocolError::new(ErrorCode::InvalidTarget);

/// The denial that a malformed, disallowed, or broadened RFC 9396
/// `authorization_details` parameter produces.
const INVALID_AUTHORIZATION_DETAILS: ProtocolError =
    ProtocolError::new(ErrorCode::InvalidAuthorizationDetails);

/// The denial that a missing required mutual TLS client certificate produces.
const INVALID_CLIENT: ProtocolError = ProtocolError::new(ErrorCode::InvalidClient);

/// The compact form of one issued access token.
///
/// The value holds the text of the token, which is a bearer credential. It is
/// minted only by the token endpoint, and no other constructor is public.
///
/// # Security invariant
///
/// The [`fmt::Debug`] form writes a fixed placeholder, so a log line, a panic
/// message, or a failed assertion cannot disclose a credential that a resource
/// server accepts. The value is not `Display`, so a caller must reach for
/// [`AccessToken::as_str`] to write it, and an adapter writes it to exactly one
/// response body.
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct AccessToken(String);

impl AccessToken {
    /// Wraps the compact form that the token endpoint assembled.
    ///
    /// # Security invariant
    ///
    /// The constructor is crate visible, so a caller outside this crate cannot
    /// fabricate a token from text that it chose.
    pub(crate) fn new(compact: String) -> AccessToken {
        AccessToken(compact)
    }

    /// Returns the compact form, which is the value that the response carries.
    ///
    /// # Security invariant
    ///
    /// The slice is the token that this server signed, so a caller that writes
    /// it places a credential on the wire. The caller must write it to the
    /// response body alone and must not place it in a log line, a cookie, or a
    /// URL.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AccessToken {
    /// Writes a placeholder and never the token.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken(<redacted>)")
    }
}

impl Drop for AccessToken {
    /// Erases the token.
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The compact form of one issued OpenID Connect identifier token (`id_token`).
///
/// # Security invariant
///
/// Distinct from [`AccessToken`] so an identifier token cannot be presented or
/// serialized where an access token belongs. Its [`fmt::Debug`] form is
/// redacted and its bytes zeroize on drop.
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct IdToken(String);

impl IdToken {
    /// Wraps the compact JWS assembled by the token endpoint.
    pub(crate) fn new(compact: String) -> IdToken {
        IdToken(compact)
    }

    /// Returns the compact JWS string for the JSON token response body.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for IdToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IdToken(<redacted>)")
    }
}

impl Drop for IdToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The members that RFC 6749 section 5.1 and OpenID Connect Core 1.0 section
/// 3.1.3.3 define in a successful token response.
///
/// The type carries the compact access token, the token type, the lifetime, the
/// granted scope set, an optional rotating refresh token, and an optional
/// OpenID Connect identifier token (emitted only when the effective scope
/// contains `openid`).
///
/// # Security invariant
///
/// The token type is a constant that this type reads, so a response cannot
/// report a scheme that the specification does not define. The access token,
/// optional refresh token, and optional identifier token redact themselves in
/// debug output and zeroize on drop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenResponse {
    access_token: AccessToken,
    token_type: TokenType,
    expires_in: Lifetime,
    scope: Option<Scope>,
    authorization_details: Option<AuthorizationDetails>,
    refresh_token: Option<RefreshToken>,
    id_token: Option<IdToken>,
    dpop_nonce: Option<DpopNonce>,
    issued_token_type: Option<&'static str>,
}

impl TokenResponse {
    /// Creates the response that the exchange returns.
    pub(crate) fn new(
        access_token: AccessToken,
        expires_in: Lifetime,
        scope: Option<Scope>,
        refresh_token: Option<RefreshToken>,
    ) -> TokenResponse {
        TokenResponse {
            access_token,
            token_type: TokenType::Bearer,
            expires_in,
            scope: scope.filter(|s| !s.is_empty()),
            authorization_details: None,
            refresh_token,
            id_token: None,
            dpop_nonce: None,
            issued_token_type: None,
        }
    }

    /// Attaches optional RFC 9396 rich authorization details to this response.
    pub(crate) fn with_authorization_details(
        mut self,
        authorization_details: Option<AuthorizationDetails>,
    ) -> TokenResponse {
        self.authorization_details = authorization_details;
        self
    }

    /// Sets an explicit [`TokenType`] (such as [`TokenType::Na`] for an
    /// issued ID-JAG assertion).
    pub(crate) const fn with_token_type(mut self, token_type: TokenType) -> TokenResponse {
        self.token_type = token_type;
        self
    }

    /// Marks this response as sender-constrained (`token_type = "DPoP"`) and
    /// attaches a proactive authorization-server `DPoP-Nonce`.
    pub(crate) fn with_dpop(mut self, dpop_nonce: DpopNonce) -> TokenResponse {
        self.token_type = TokenType::Dpop;
        self.dpop_nonce = Some(dpop_nonce);
        self
    }

    /// Attaches an issued OpenID Connect identifier token to this response.
    pub(crate) fn with_id_token(mut self, id_token: IdToken) -> TokenResponse {
        self.id_token = Some(id_token);
        self
    }

    /// Attaches the RFC 8693 `issued_token_type` URN to this response.
    pub(crate) const fn with_issued_token_type(
        mut self,
        issued_token_type: &'static str,
    ) -> TokenResponse {
        self.issued_token_type = Some(issued_token_type);
        self
    }

    /// Returns the issued access token.
    #[must_use]
    pub fn access_token(&self) -> &AccessToken {
        &self.access_token
    }

    /// Returns the token type (`"Bearer"` or `"DPoP"`).
    #[must_use]
    pub const fn token_type(&self) -> &'static str {
        self.token_type.as_str()
    }

    /// Returns a proactive server-issued `DPoP-Nonce` header value when the
    /// issued token is DPoP-bound.
    #[must_use]
    pub fn dpop_nonce(&self) -> Option<&DpopNonce> {
        self.dpop_nonce.as_ref()
    }

    /// Returns the lifetime of the issued access token.
    #[must_use]
    pub const fn expires_in(&self) -> Lifetime {
        self.expires_in
    }

    /// Returns the granted scope set, or `None` when the grant authorized no
    /// scope tokens (RFC 9396 section 3.1).
    #[must_use]
    pub fn scope(&self) -> Option<&Scope> {
        self.scope.as_ref()
    }

    /// Returns the RFC 9396 rich authorization details granted on this token
    /// response, when present.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.authorization_details.as_ref()
    }

    /// Returns the rotating refresh token, when issued.
    ///
    /// # Security invariant
    ///
    /// The refresh token is a bearer credential whose [`fmt::Debug`] output is
    /// redacted and whose bytes zeroize on drop. Adapters must write it to the
    /// single JSON response body with `Cache-Control: no-store` and never to
    /// logs or URLs.
    #[must_use]
    pub fn refresh_token(&self) -> Option<&RefreshToken> {
        self.refresh_token.as_ref()
    }

    /// Returns the OpenID Connect identifier token, emitted only when the
    /// effective scope contains `openid`.
    #[must_use]
    pub fn id_token(&self) -> Option<&IdToken> {
        self.id_token.as_ref()
    }

    /// Returns the RFC 8693 `issued_token_type` URI when the response was
    /// produced by a token-exchange grant.
    #[must_use]
    pub const fn issued_token_type(&self) -> Option<&'static str> {
        self.issued_token_type
    }
}

/// Closed outcome of a `/oauth2/token` exchange or issuance request.
///
/// # Security invariant
///
/// Carries the server-issued `DPoP-Nonce` directly inside
/// [`TokenOutcome::UseDpopNonce`] so HTTP adapters return the exact challenge
/// nonce without minting a second nonce independently, and carries the exact
/// `Retry-After` lifetime inside [`TokenOutcome::RateLimited`] when a
/// per-client issuance quota is exceeded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenOutcome {
    /// Tokens were issued and persisted atomically.
    Issued(TokenResponse),
    /// A fresh authorization-server `DPoP-Nonce` retry challenge is required
    /// before the token request can be processed.
    UseDpopNonce(DpopNonce),
    /// The authenticated client exceeded its configured per-minute token
    /// issuance quota and must wait at least `retry_after`.
    RateLimited {
        /// Minimum duration until the current quota window resets.
        retry_after: Lifetime,
    },
}

impl TokenOutcome {
    /// Returns the issued [`TokenResponse`] when token issuance succeeded.
    #[must_use]
    pub fn as_issued(&self) -> Option<&TokenResponse> {
        match self {
            TokenOutcome::Issued(response) => Some(response),
            TokenOutcome::UseDpopNonce(_) | TokenOutcome::RateLimited { .. } => None,
        }
    }

    /// Consumes this outcome and returns the [`TokenResponse`] when token
    /// issuance succeeded.
    #[must_use]
    pub fn into_issued(self) -> Option<TokenResponse> {
        match self {
            TokenOutcome::Issued(response) => Some(response),
            TokenOutcome::UseDpopNonce(_) | TokenOutcome::RateLimited { .. } => None,
        }
    }

    /// Returns the retry-after [`Lifetime`] when token issuance was throttled
    /// by the client's post-authentication quota.
    #[must_use]
    pub const fn rate_limited(&self) -> Option<Lifetime> {
        match self {
            TokenOutcome::RateLimited { retry_after } => Some(*retry_after),
            TokenOutcome::Issued(_) | TokenOutcome::UseDpopNonce(_) => None,
        }
    }
}

/// Processes one `/oauth2/token` request for `authorization_code`,
/// `refresh_token`, or `client_credentials` with RFC 9449 DPoP proof
/// verification, `DPoP-Nonce` rotation, and sender binding.
///
/// # Security invariant
///
/// Authenticates the calling client before consulting or mutating grants. Every
/// authorization code redeems once, every refresh token rotates atomically
/// through a single-use compare-and-swap, and replaying either a consumed code
/// or a rotated refresh token revokes the entire owning grant. Verifies any
/// presented `DPoP` proof before redeeming codes or rotating refresh tokens so
/// a `use_dpop_nonce` challenge never burns live grants. Enforces client
/// `dpop_bound_access_tokens`, authorization-code `dpop_jkt` binding, and
/// public-client refresh-token key binding while enabling confidential clients
/// to rotate DPoP keys on refresh.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with the capability name `grants`,
/// `replay_store`, `client_lookup`, `entropy`, or `signer` when the
/// corresponding capability cannot be reached, and [`Fault::Invariant`] when a
/// lifetime, freshly minted token digest, or claim leaves the representable
/// range.
///
/// # Examples
///
/// A body that carries an unknown code for a registered public client is
/// denied with `invalid_grant`.
///
/// ```
/// # use carozo::{
/// #     ActiveSigningKey, Algorithm, Audience, CimdRejectionReason, Client, ClientId,
/// #     ClientIdentifier, ClientLookup, ClientMetadataResolution, ClientMetadataResolver,
/// #     ClientMetadataUrl, ClientType, CodeHash, Creation, DpopNonceKey, Entropy, ExternalIssuerUrl,
/// #     ExternalKeyDirectory, ExternalKeySet, FederationCaps, Grant, GrantId, Grants, Issuance,
/// #     IssuedTokens, Issuer, KeyDirectory, KeyFetchMode, KeyId, Lifetime, Policy, PolicyLifetimes,
/// #     PortFuture, PublicKeySet, QuotaLimiter, QuotaOutcome, RandomSource, Redemption,
/// #     RegisteredRedirects, ReplayJtiHash, ReplayJtiKind, ReplayOutcome, ReplayStore, Rotation,
/// #     RotationRequest, Scope, Signature, Signer, SigningInput, Timestamp, TokenCaps, TokenHash,
/// #     TokenLookup, TrustedIssuer, TrustedIssuerId, TrustedIssuers, Unavailable, exchange,
/// # };
/// # struct OneClient(Client);
/// # impl ClientLookup for OneClient {
/// #     fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>> {
/// #         let found = (self.0.registered_id() == Some(&id)).then(|| self.0.clone());
/// #         Box::pin(async move { Ok(found) })
/// #     }
/// # }
/// # impl ClientMetadataResolver for OneClient {
/// #     fn resolve(
/// #         &self,
/// #         _url: ClientMetadataUrl,
/// #         _now: Timestamp,
/// #     ) -> PortFuture<'_, ClientMetadataResolution> {
/// #         Box::pin(async { Ok(ClientMetadataResolution::Rejected(CimdRejectionReason::Disabled)) })
/// #     }
/// # }
/// # struct NoGrants;
/// # impl Grants for NoGrants {
/// #     fn create(&self, _g: Grant) -> PortFuture<'_, Creation> {
/// #         Box::pin(async { Ok(Creation::Created) })
/// #     }
/// #     fn redeem(&self, _c: CodeHash) -> PortFuture<'_, Redemption> {
/// #         Box::pin(async { Ok(Redemption::Unknown) })
/// #     }
/// #     fn issue(&self, _g: GrantId, _t: IssuedTokens) -> PortFuture<'_, Issuance> {
/// #         Box::pin(async { Ok(Issuance::Issued) })
/// #     }
/// #     fn rotate(&self, _r: RotationRequest) -> PortFuture<'_, Rotation> {
/// #         Box::pin(async { Ok(Rotation::Unknown) })
/// #     }
/// #     fn resolve(&self, _t: TokenHash) -> PortFuture<'_, TokenLookup> {
/// #         Box::pin(async { Ok(TokenLookup::Unknown) })
/// #     }
/// #     fn revoke(&self, _g: GrantId) -> PortFuture<'_, ()> {
/// #         Box::pin(async { Ok(()) })
/// #     }
/// #     fn revoke_by_client(&self, _c: ClientIdentifier) -> PortFuture<'_, u64> {
/// #         Box::pin(async { Ok(0) })
/// #     }
/// #     fn revoke_by_principal(&self, _p: carozo::PrincipalId) -> PortFuture<'_, u64> {
/// #         Box::pin(async { Ok(0) })
/// #     }
/// #     fn issue_client_token(&self, _g: carozo::ClientTokenGrant) -> PortFuture<'_, Creation> {
/// #         Box::pin(async { Ok(Creation::Created) })
/// #     }
/// # }
/// # impl ReplayStore for NoGrants {
/// #     fn consume_replay_jti(
/// #         &self,
/// #         _k: ReplayJtiKind,
/// #         _d: ReplayJtiHash,
/// #         _n: Timestamp,
/// #         _e: Timestamp,
/// #     ) -> PortFuture<'_, ReplayOutcome> {
/// #         Box::pin(async { Ok(ReplayOutcome::Accepted) })
/// #     }
/// # }
/// # impl KeyDirectory for NoGrants {
/// #     fn keys(&self) -> PortFuture<'_, PublicKeySet> {
/// #         Box::pin(async { Err(Unavailable::new("key_directory")) })
/// #     }
/// # }
/// # impl TrustedIssuers for NoGrants {
/// #     fn find_by_issuer(&self, _i: ExternalIssuerUrl) -> PortFuture<'_, Option<TrustedIssuer>> {
/// #         Box::pin(async { Ok(None) })
/// #     }
/// #     fn find_by_id(&self, _id: TrustedIssuerId) -> PortFuture<'_, Option<TrustedIssuer>> {
/// #         Box::pin(async { Ok(None) })
/// #     }
/// # }
/// # impl ExternalKeyDirectory for NoGrants {
/// #     fn keys_for_issuer(
/// #         &self,
/// #         _i: TrustedIssuer,
/// #         _m: KeyFetchMode,
/// #         _n: Timestamp,
/// #     ) -> PortFuture<'_, ExternalKeySet> {
/// #         Box::pin(async { Err(Unavailable::new("external_key_directory")) })
/// #     }
/// # }
/// # impl QuotaLimiter for NoGrants {
/// #     fn check_token_issuance(
/// #         &self,
/// #         _c: ClientIdentifier,
/// #         _l: u32,
/// #         _n: Timestamp,
/// #     ) -> PortFuture<'_, QuotaOutcome> {
/// #         Box::pin(async { Ok(QuotaOutcome::Permitted) })
/// #     }
/// # }
/// # struct NoSigner;
/// # impl Signer for NoSigner {
/// #     fn sign(&self, _k: KeyId, _i: SigningInput) -> PortFuture<'_, Signature> {
/// #         Box::pin(async { Ok(Signature::from_bytes([0u8; 64])) })
/// #     }
/// # }
/// # struct ZeroSource;
/// # impl RandomSource for ZeroSource {
/// #     fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable> {
/// #         dst.fill(1);
/// #         Ok(())
/// #     }
/// # }
/// # fn block_on<F: core::future::Future>(future: F) -> F::Output {
/// #     let mut future = core::pin::pin!(future);
/// #     let waker = core::task::Waker::noop();
/// #     let mut context = core::task::Context::from_waker(waker);
/// #     loop {
/// #         if let core::task::Poll::Ready(output) = future.as_mut().poll(&mut context) {
/// #             return output;
/// #         }
/// #     }
/// # }
/// let issuer = Issuer::parse("https://issuer.example").unwrap();
/// let key = ActiveSigningKey::new(KeyId::parse("2026-11-signing").unwrap(), Algorithm::Es256);
/// let policy = Policy::new(PolicyLifetimes {
///     access_token: Lifetime::from_millis(900_000),
///     refresh_token: Lifetime::from_millis(86_400_000),
///     authorization_code: Lifetime::from_millis(600_000),
///     identifier_token: Lifetime::from_millis(300_000),
///     parked_request: Lifetime::from_millis(450_000),
///     session: Lifetime::from_millis(3_600_000),
/// });
/// let client = Client::new(
///     ClientId::parse("sample-app").unwrap(),
///     RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap(),
///     Scope::parse("example:read").unwrap(),
///     Audience::parse(&["https://api.example.test"]).unwrap(),
/// );
/// let clients = OneClient(client);
/// let grants = NoGrants;
/// let signer = NoSigner;
/// let source = ZeroSource;
/// let entropy = Entropy::new(&source);
/// let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
/// let caps = TokenCaps {
///     now: Timestamp::from_millis(1_700_000_000_000),
///     policy: &policy,
///     issuer: &issuer,
///     clients: &clients,
///     client_metadata: &clients,
///     grants: &grants,
///     replay: &grants,
///     signer: &signer,
///     key: &key,
///     federation: FederationCaps {
///         keys: &grants,
///         trusted_issuers: &grants,
///         external_keys: &grants,
///     },
///     quota: &grants,
///     entropy,
///     dpop_nonce_key: &nonce_key,
///     dpop_origin: None,
///     presented_cert: None,
/// };
/// let body = "grant_type=authorization_code&code=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\
///             &client_id=sample-app";
/// let decision =
///     block_on(exchange(&caps, None, None, body)).expect("the fixture answers");
/// assert_eq!(
///     decision.outcome.denial().map(|error| error.code().as_str()),
///     Some("invalid_grant")
/// );
/// ```
pub async fn exchange(
    caps: &TokenCaps<'_>,
    auth_header: Option<&str>,
    dpop_header: Option<&str>,
    body: &str,
) -> Result<Decision<TokenOutcome>, Fault> {
    let form = match Form::parse_with_multi(body, &[RESOURCE_FIELD, AUDIENCE_FIELD]) {
        Ok(form) => form,
        Err(WireError::EmptyMultiValue | WireError::TooManyRepeatedValues) => {
            return Ok(Decision::denied(INVALID_TARGET, AuditTrail::empty()));
        }
        Err(_) => return Ok(Decision::denied(INVALID_REQUEST, AuditTrail::empty())),
    };
    let mut audit = AuditTrail::empty();

    let Some(grant_type) = form.value(GRANT_TYPE_FIELD) else {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };

    // Repeated `audience` parameters are permitted only on RFC 8693 token
    // exchange.
    if grant_type != GRANT_TYPE_TOKEN_EXCHANGE && form.values(AUDIENCE_FIELD).len() > 1 {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    }

    let core_caps = caps.core_caps();
    let auth_caps = core_caps.client_auth_caps();

    match grant_type {
        GRANT_TYPE_AUTHORIZATION_CODE => {
            let client = match client_auth::authenticate(
                &auth_caps,
                auth_header,
                &form,
                AuthPolicy::PublicOrConfidential,
                &mut audit,
            )
            .await?
            {
                ClientAuthOutcome::Authenticated(client) => client,
                ClientAuthOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
            };
            if !client.allowed_grants().has_authorization_code() {
                return Ok(Decision::denied(UNAUTHORIZED_CLIENT, audit));
            }
            if let Some(retry_after) = check_client_quota(&core_caps, &client, &mut audit).await? {
                return Ok(Decision::granted(
                    TokenOutcome::RateLimited { retry_after },
                    audit,
                ));
            }
            exchange_authorization_code(&core_caps, &client, &form, dpop_header, audit).await
        }
        GRANT_TYPE_REFRESH_TOKEN => {
            let client = match client_auth::authenticate(
                &auth_caps,
                auth_header,
                &form,
                AuthPolicy::PublicOrConfidential,
                &mut audit,
            )
            .await?
            {
                ClientAuthOutcome::Authenticated(client) => client,
                ClientAuthOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
            };
            if !client.allowed_grants().has_refresh_token() {
                return Ok(Decision::denied(UNAUTHORIZED_CLIENT, audit));
            }
            if let Some(retry_after) = check_client_quota(&core_caps, &client, &mut audit).await? {
                return Ok(Decision::granted(
                    TokenOutcome::RateLimited { retry_after },
                    audit,
                ));
            }
            exchange_refresh_token(&core_caps, &client, &form, dpop_header, audit).await
        }
        GRANT_TYPE_CLIENT_CREDENTIALS => {
            let client = match client_auth::authenticate(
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
            client_credentials::issue_for_authenticated(
                &core_caps,
                &client,
                &form,
                dpop_header,
                audit,
            )
            .await
        }
        GRANT_TYPE_TOKEN_EXCHANGE => {
            token_exchange::exchange_for_request(caps, auth_header, dpop_header, &form, audit).await
        }
        GRANT_TYPE_JWT_BEARER => {
            jwt_bearer::issue_for_request(caps, auth_header, dpop_header, &form, audit).await
        }
        _ => Ok(Decision::denied(UNSUPPORTED_GRANT_TYPE, audit)),
    }
}

/// Validated parameters for signing and persisting one non-interactive access
/// token (`client_credentials`, `jwt-bearer`, or `token-exchange`).
pub(crate) struct NonInteractiveIssuance<'a> {
    pub(crate) client: &'a Client,
    pub(crate) subject: TokenSubject,
    pub(crate) grant_kind: NonInteractiveGrantKind,
    pub(crate) permissions: GrantedPermissions,
    pub(crate) audience: Audience,
    pub(crate) lifetime: Lifetime,
    pub(crate) expires_at: Timestamp,
    pub(crate) confirmation: Option<ConfirmationClaim>,
    pub(crate) dpop_nonce: Option<DpopNonce>,
    pub(crate) actor_chain: Option<ActorChain>,
    pub(crate) issued_token_type: Option<&'static str>,
}

/// Signs and persists one non-interactive RFC 9068 `at+jwt` access token
/// atomically before emitting its grant-specific audit event.
///
/// # Security invariant
///
/// Signs the access token before calling [`crate::Grants::issue_client_token`]
/// so a transient signer outage leaves zero orphaned grant or token records,
/// never issues a refresh token or identifier token, and returns
/// [`Fault::Invariant`] if a freshly minted grant identifier or token digest
/// collides.
pub(crate) async fn issue_non_interactive_token(
    caps: &CoreTokenCaps<'_>,
    params: NonInteractiveIssuance<'_>,
    mut audit: AuditTrail,
    make_event: impl FnOnce(&GrantId) -> AuditEvent,
) -> Result<Decision<TokenOutcome>, Fault> {
    let grant_id = caps.entropy.grant_id().map_err(Fault::Unavailable)?;
    let token_id = caps.entropy.token_id().map_err(Fault::Unavailable)?;

    let input = jwt::access_token_signing_input(&AccessTokenClaims {
        subject: &params.subject,
        client_id: params.client.id(),
        audience: &params.audience,
        effective_scope: params.permissions.scopes(),
        authorization_details: params.permissions.authorization_details(),
        auth_time: None,
        auth_strength: None,
        token_id,
        issuer: caps.issuer,
        key: caps.key.key_id(),
        algorithm: caps.key.algorithm(),
        issued_at: caps.now,
        expires_at: params.expires_at,
        confirmation: params.confirmation.as_ref(),
        actor_chain: params.actor_chain.as_ref(),
    })?;
    let signature = caps
        .signer
        .sign(caps.key.key_id().clone(), SigningInput::new(input.clone()))
        .await
        .map_err(|_| Fault::unavailable("signer"))?;
    let compact = format!("{input}.{}", signature.to_base64url());
    let access_token = AccessToken::new(compact);

    let grant = ClientTokenGrant::new_non_interactive(
        grant_id,
        params.client.id().clone(),
        params.subject,
        params.grant_kind,
        params.permissions.clone(),
        params.audience,
        TokenHash::from_token_id(&token_id),
        caps.now,
        params.expires_at,
    )
    .with_confirmation(params.confirmation)
    .with_actor_chain(params.actor_chain);

    match caps
        .grants
        .issue_client_token(grant)
        .await
        .map_err(|_| Fault::unavailable("grants"))?
    {
        Creation::Created => {}
        Creation::Duplicate => {
            return Err(Fault::invariant(
                "a freshly minted non-interactive grant or token digest collided",
            ));
        }
    }

    audit.push(make_event(&grant_id));
    let (scope, authorization_details) = params.permissions.into_parts();
    let mut response = TokenResponse::new(access_token, params.lifetime, Some(scope), None)
        .with_authorization_details(authorization_details);
    if let Some(issued_token_type) = params.issued_token_type {
        response = response.with_issued_token_type(issued_token_type);
    }
    if let Some(fresh_nonce) = params.dpop_nonce {
        response = response.with_dpop(fresh_nonce);
    }
    Ok(Decision::granted(TokenOutcome::Issued(response), audit))
}

/// Outcome of evaluating mutually exclusive sender binding (DPoP or mutual TLS
/// client certificate thumbprint) on a token issuance request.
pub(crate) enum SenderBindingOutcome {
    /// Sender binding succeeded with an optional confirmation claim and
    /// optional proactive DPoP nonce.
    Bound {
        confirmation: Option<ConfirmationClaim>,
        dpop_nonce: Option<DpopNonce>,
    },
    /// A fresh authorization-server `DPoP-Nonce` retry challenge is required.
    UseDpopNonce(DpopNonce),
    /// Sender binding failed with a closed protocol error.
    Denied(ProtocolError),
}

/// Enforces the authenticated client's optional post-authentication token
/// issuance quota.
///
/// # Security invariant
///
/// Must run strictly after client authentication (or external assertion
/// verification for secretless workloads) so unauthenticated callers cannot
/// exhaust a client's quota bucket. Also returns `Ok(None)` defensively for
/// [`ClientAuth::None`] alongside the registration ban in [`Client::build`].
pub(crate) async fn check_client_quota(
    caps: &CoreTokenCaps<'_>,
    client: &Client,
    audit: &mut AuditTrail,
) -> Result<Option<Lifetime>, Fault> {
    if matches!(client.auth(), ClientAuth::None) {
        return Ok(None);
    }
    let Some(limit) = client.workload_governance().tokens_per_minute() else {
        return Ok(None);
    };
    match caps
        .quota
        .check_token_issuance(client.id().clone(), limit, caps.now)
        .await
        .map_err(|_| Fault::unavailable("quota_limiter"))?
    {
        QuotaOutcome::Permitted => Ok(None),
        QuotaOutcome::Exceeded { retry_after } => {
            audit.push(AuditEvent::client_rate_limited(client.id()));
            Ok(Some(retry_after))
        }
    }
}

/// Evaluates mutually exclusive sender confirmation (DPoP `cnf.jkt` versus
/// mutual TLS `cnf.x5t#S256`) for one authenticated token issuance request.
pub(crate) async fn resolve_sender_binding(
    caps: &CoreTokenCaps<'_>,
    client: &Client,
    dpop_header: Option<&str>,
    audit: &mut AuditTrail,
) -> Result<SenderBindingOutcome, Fault> {
    if client.requires_tls_client_certificate_bound_access_tokens() {
        if dpop_header.is_some() {
            audit.push(AuditEvent::dpop_proof_rejected());
            return Ok(SenderBindingOutcome::Denied(INVALID_DPOP_PROOF));
        }
        let Some(cert) = caps
            .presented_cert
            .filter(|cert| !cert.is_expired_at(caps.now))
        else {
            audit.push(AuditEvent::mtls_client_auth_failed());
            return Ok(SenderBindingOutcome::Denied(INVALID_CLIENT));
        };
        return Ok(SenderBindingOutcome::Bound {
            confirmation: Some(ConfirmationClaim::CertThumbprint(cert.thumbprint())),
            dpop_nonce: None,
        });
    }

    let dpop_ctx = DpopVerificationContext::from_policy(
        caps.issuer,
        caps.policy,
        caps.dpop_nonce_key,
        caps.now,
    );
    let dpop = match verify_and_consume_as_proof(
        dpop_header,
        DpopHttpMethod::Post,
        caps.effective_dpop_origin(),
        Endpoint::Token,
        &dpop_ctx,
        caps.replay,
        audit,
    )
    .await?
    {
        AsDpopOutcome::Absent => None,
        AsDpopOutcome::Accepted { jkt, fresh_nonce } => Some((jkt, fresh_nonce)),
        AsDpopOutcome::UseDpopNonce(fresh_nonce) => {
            return Ok(SenderBindingOutcome::UseDpopNonce(fresh_nonce));
        }
        AsDpopOutcome::InvalidProof => {
            return Ok(SenderBindingOutcome::Denied(INVALID_DPOP_PROOF));
        }
    };
    if client.requires_dpop_bound_access_tokens() && dpop.is_none() {
        audit.push(AuditEvent::dpop_proof_rejected());
        return Ok(SenderBindingOutcome::Denied(INVALID_DPOP_PROOF));
    }
    match dpop {
        Some((jkt, fresh_nonce)) => Ok(SenderBindingOutcome::Bound {
            confirmation: Some(ConfirmationClaim::DpopJkt(jkt)),
            dpop_nonce: Some(fresh_nonce),
        }),
        None => Ok(SenderBindingOutcome::Bound {
            confirmation: None,
            dpop_nonce: None,
        }),
    }
}

/// Parses optional repeated RFC 8707 `resource` parameters and verifies that
/// every requested resource URI is a subset of `allowed`.
pub(crate) fn parse_requested_resources(
    form: &Form<'_>,
    allowed: &Audience,
) -> Result<Option<Audience>, ProtocolError> {
    let resources = form.values(RESOURCE_FIELD);
    if resources.is_empty() {
        return Ok(None);
    }
    let parsed = Audience::from_uris(&resources).map_err(|_| INVALID_TARGET)?;
    if !parsed.is_subset_of(allowed) {
        return Err(INVALID_TARGET);
    }
    Ok(Some(parsed))
}

/// Handles `grant_type=authorization_code` for an authenticated client.
async fn exchange_authorization_code(
    caps: &CoreTokenCaps<'_>,
    registered: &Client,
    form: &Form<'_>,
    dpop_header: Option<&str>,
    mut audit: AuditTrail,
) -> Result<Decision<TokenOutcome>, Fault> {
    let Some(raw_code) = form.value(CODE_FIELD) else {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };

    // Validate RFC 8707 `resource` syntax and registered-client subset before
    // redeeming the authorization code so a malformed target never burns a
    // live code.
    let requested_audience = match parse_requested_resources(form, registered.audience()) {
        Ok(audience) => audience,
        Err(error) => return Ok(Decision::denied(error, audit)),
    };

    // Parse and policy-check optional RFC 9396 `authorization_details` before
    // sender binding or code redemption so malformed or disallowed details
    // never burn a live authorization code.
    let requested_authorization_details = match form.value(AUTHORIZATION_DETAILS_FIELD) {
        None => None,
        Some(raw_details) => match AuthorizationDetails::parse_json(raw_details) {
            Ok(details) => {
                let effective_target = requested_audience
                    .as_ref()
                    .unwrap_or_else(|| registered.audience());
                if details
                    .validate_for_client(registered.authorization_details_types(), effective_target)
                    .is_err()
                {
                    audit.push(AuditEvent::authorization_details_refused(registered.id()));
                    return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
                }
                Some(details)
            }
            Err(_) => {
                audit.push(AuditEvent::authorization_details_refused(registered.id()));
                return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
            }
        },
    };

    // Verify DPoP proof or mutual TLS certificate binding before redeeming the
    // authorization code so a `use_dpop_nonce` challenge or invalid proof
    // never burns live grant state.
    let (confirmation, dpop_nonce) =
        match resolve_sender_binding(caps, registered, dpop_header, &mut audit).await? {
            SenderBindingOutcome::Bound {
                confirmation,
                dpop_nonce,
            } => (confirmation, dpop_nonce),
            SenderBindingOutcome::UseDpopNonce(fresh_nonce) => {
                return Ok(Decision::granted(
                    TokenOutcome::UseDpopNonce(fresh_nonce),
                    audit,
                ));
            }
            SenderBindingOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
        };

    let Ok(code) = AuthorizationCode::parse(raw_code) else {
        return Ok(Decision::denied(INVALID_GRANT, audit));
    };

    let redemption = caps
        .grants
        .redeem(CodeHash::from_code(&code))
        .await
        .map_err(|_| Fault::unavailable("grants"))?;
    let grant = match redemption {
        Redemption::Unknown => return Ok(Decision::denied(INVALID_GRANT, audit)),
        Redemption::Consumed(compromised) => {
            // RFC 6749 section 4.1.2 requires revoking tokens previously issued
            // from the compromised authorization code.
            caps.grants
                .revoke(compromised)
                .await
                .map_err(|_| Fault::unavailable("grants"))?;
            audit.push(AuditEvent::code_replayed(&compromised));
            audit.push(AuditEvent::grant_revoked(
                &compromised,
                RevocationReason::CodeReplayed,
            ));
            return Ok(Decision::denied(INVALID_GRANT, audit));
        }
        Redemption::Open(grant) => *grant,
    };

    if grant.consent().client() != registered.id() {
        audit.push(AuditEvent::client_mismatch(grant.id()));
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }

    if let Some(received) = form.value(REDIRECT_URI_FIELD)
        && received != grant.binding().redirect().as_str()
    {
        audit.push(AuditEvent::redirect_mismatch(grant.id()));
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }

    if !grant.is_redeemable_at(caps.now) {
        audit.push(AuditEvent::code_expired(grant.id()));
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }

    let Some(Ok(verifier)) = form.value(CODE_VERIFIER_FIELD).map(CodeVerifier::parse) else {
        audit.push(AuditEvent::verifier_missing(grant.id()));
        return Ok(Decision::denied(INVALID_GRANT, audit));
    };
    if !grant
        .binding()
        .challenge()
        .matches(&Challenge::from_verifier(&verifier))
    {
        audit.push(AuditEvent::verifier_mismatch(grant.id()));
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }

    // RFC 8707 section 2: any `resource` requested at the token endpoint must
    // also be a subset of the audience authorized at consent time.
    let effective_audience = match &requested_audience {
        Some(requested) => {
            if !requested.is_subset_of(grant.consent().audience()) {
                return Ok(Decision::denied(INVALID_TARGET, audit));
            }
            requested
        }
        None => grant.consent().audience(),
    };
    let effective_authorization_details = match &requested_authorization_details {
        Some(requested) => {
            let Some(granted) = grant.consent().authorization_details() else {
                audit.push(AuditEvent::authorization_details_refused(registered.id()));
                return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
            };
            if !requested.is_subset_of(granted)
                || requested
                    .validate_locations_against(effective_audience)
                    .is_err()
            {
                audit.push(AuditEvent::authorization_details_refused(registered.id()));
                return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
            }
            Some(requested)
        }
        None => {
            let granted = grant.consent().authorization_details();
            if let Some(details) = granted
                && details
                    .validate_locations_against(effective_audience)
                    .is_err()
            {
                audit.push(AuditEvent::authorization_details_refused(registered.id()));
                return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
            }
            granted
        }
    };

    // RFC 9449 section 10: if the authorization request committed a `dpop_jkt`
    // (via direct query or PAR), require a matching DPoP proof key here.
    let dpop_jkt = confirmation.as_ref().and_then(ConfirmationClaim::dpop_jkt);
    if let Some(expected_jkt) = grant.binding().dpop_jkt()
        && dpop_jkt != Some(expected_jkt)
    {
        audit.push(AuditEvent::dpop_proof_rejected());
        return Ok(Decision::denied(INVALID_DPOP_PROOF, audit));
    }

    audit.push(AuditEvent::code_redeemed(&grant));

    let lifetime = caps.policy.access_token_lifetime_for(registered);
    let expires_at = caps.now.checked_add(lifetime).ok_or(Fault::invariant(
        "the access token expiry leaves the representable range",
    ))?;

    let token_id = caps.entropy.token_id().map_err(Fault::Unavailable)?;
    // RFC 9449 section 5 binds refresh tokens to DPoP keys for public clients
    // only; RFC 8705 section 4 binds refresh tokens to the client certificate
    // thumbprint when certificate-bound tokens are enabled.
    let (refresh_token, refresh_record) = if registered.issues_refresh_tokens() {
        let refresh = caps.entropy.refresh_token().map_err(Fault::Unavailable)?;
        let refresh_expires_at = grant
            .issued_at()
            .checked_add(caps.policy.refresh_token_lifetime())
            .ok_or(Fault::invariant(
                "the refresh token expiry leaves the representable range",
            ))?;
        let refresh_confirmation = match &confirmation {
            Some(ConfirmationClaim::CertThumbprint(thumbprint)) => {
                Some(ConfirmationClaim::CertThumbprint(*thumbprint))
            }
            Some(ConfirmationClaim::DpopJkt(jkt)) if !registered.auth().is_confidential() => {
                Some(ConfirmationClaim::DpopJkt(jkt.clone()))
            }
            _ => None,
        };
        let record =
            IssuedRefreshToken::new(TokenHash::from_refresh_token(&refresh), refresh_expires_at)
                .with_confirmation(refresh_confirmation);
        (Some(refresh), Some(record))
    } else {
        (None, None)
    };

    // Sign the access token and optional identifier token before calling
    // `Grants::issue` so a transient signer outage returns
    // `Fault::Unavailable("signer")` without committing `tokens_issued = true`.
    let (access_token, id_token) = sign_interactive_pair(
        caps,
        InteractiveSigningInput {
            principal_id: grant.consent().principal(),
            client_id: grant.consent().client(),
            audience: effective_audience,
            effective_scope: grant.consent().scopes(),
            authorization_details: effective_authorization_details,
            auth_time: grant.auth_time(),
            auth_strength: grant.auth_strength(),
            nonce: grant.nonce(),
            token_id,
            access_expires_at: expires_at,
            confirmation: confirmation.as_ref(),
        },
    )
    .await?;

    let issued = IssuedTokens::new(
        refresh_record,
        TokenHash::from_token_id(&token_id),
        expires_at,
        caps.now,
    )
    .with_access_confirmation(confirmation)
    .with_access_audience(requested_audience);
    match caps
        .grants
        .issue(*grant.id(), issued)
        .await
        .map_err(|_| Fault::unavailable("grants"))?
    {
        Issuance::Issued => {}
        Issuance::Duplicate => {
            return Err(Fault::invariant(
                "a freshly minted token digest collided with an existing record",
            ));
        }
        Issuance::NotEligible => return Ok(Decision::denied(INVALID_GRANT, audit)),
    }

    let mut response = TokenResponse::new(
        access_token,
        lifetime,
        Some(grant.consent().scopes().clone()),
        refresh_token,
    )
    .with_authorization_details(effective_authorization_details.cloned());
    if let Some(fresh_nonce) = dpop_nonce {
        response = response.with_dpop(fresh_nonce);
    }
    audit.push(AuditEvent::token_issued(&grant));

    if let Some(id_token) = id_token {
        response = response.with_id_token(id_token);
        audit.push(AuditEvent::id_token_issued(&grant));
    }

    Ok(Decision::granted(TokenOutcome::Issued(response), audit))
}

/// Handles `grant_type=refresh_token` for an authenticated client.
async fn exchange_refresh_token(
    caps: &CoreTokenCaps<'_>,
    registered: &Client,
    form: &Form<'_>,
    dpop_header: Option<&str>,
    mut audit: AuditTrail,
) -> Result<Decision<TokenOutcome>, Fault> {
    let Some(raw_refresh) = form.value(REFRESH_TOKEN_FIELD) else {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };

    let requested_audience = match parse_requested_resources(form, registered.audience()) {
        Ok(audience) => audience,
        Err(error) => return Ok(Decision::denied(error, audit)),
    };

    // Parse and policy-check optional RFC 9396 `authorization_details` before
    // sender binding or rotation so malformed or disallowed details never burn
    // a live refresh token.
    let requested_authorization_details = match form.value(AUTHORIZATION_DETAILS_FIELD) {
        None => None,
        Some(raw_details) => match AuthorizationDetails::parse_json(raw_details) {
            Ok(details) => {
                let effective_target = requested_audience
                    .as_ref()
                    .unwrap_or_else(|| registered.audience());
                if details
                    .validate_for_client(registered.authorization_details_types(), effective_target)
                    .is_err()
                {
                    audit.push(AuditEvent::authorization_details_refused(registered.id()));
                    return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
                }
                Some(details)
            }
            Err(_) => {
                audit.push(AuditEvent::authorization_details_refused(registered.id()));
                return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
            }
        },
    };

    // Verify DPoP proof or mutual TLS certificate binding before rotating the
    // refresh token so a `use_dpop_nonce` challenge or malformed proof never
    // burns a live refresh token.
    let (confirmation, dpop_nonce) =
        match resolve_sender_binding(caps, registered, dpop_header, &mut audit).await? {
            SenderBindingOutcome::Bound {
                confirmation,
                dpop_nonce,
            } => (confirmation, dpop_nonce),
            SenderBindingOutcome::UseDpopNonce(fresh_nonce) => {
                return Ok(Decision::granted(
                    TokenOutcome::UseDpopNonce(fresh_nonce),
                    audit,
                ));
            }
            SenderBindingOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
        };

    let Ok(presented) = RefreshToken::parse(raw_refresh) else {
        return Ok(Decision::denied(INVALID_GRANT, audit));
    };

    let requested_scope = match form.value(SCOPE_FIELD) {
        None => None,
        Some(raw_scope) => match Scope::parse(raw_scope) {
            Ok(scope) => Some(scope),
            Err(_) => return Ok(Decision::denied(INVALID_SCOPE, audit)),
        },
    };

    let next_refresh = caps.entropy.refresh_token().map_err(Fault::Unavailable)?;
    let next_token_id = caps.entropy.token_id().map_err(Fault::Unavailable)?;

    let lifetime = caps.policy.access_token_lifetime_for(registered);
    let access_expires_at = caps.now.checked_add(lifetime).ok_or(Fault::invariant(
        "the access token expiry leaves the representable range",
    ))?;

    let dpop_jkt = confirmation
        .as_ref()
        .and_then(ConfirmationClaim::dpop_jkt)
        .cloned();
    let presented_cert_thumbprint = caps
        .presented_cert
        .filter(|cert| !cert.is_expired_at(caps.now))
        .map(|cert| cert.thumbprint());
    let presented_hash = TokenHash::from_refresh_token(&presented);

    // Pre-sign the replacement access token and optional refreshed ID token
    // BEFORE committing `Grants::rotate` whenever the presented refresh token
    // is active and satisfies all rotation preconditions. A transient signer
    // outage therefore returns `Fault::Unavailable("signer")` without burning
    // the live refresh token or triggering replay revocation on retry.
    let pre_signed = match caps
        .grants
        .resolve(presented_hash)
        .await
        .map_err(|_| Fault::unavailable("grants"))?
    {
        TokenLookup::Active(record) if record.kind() == TokenKind::Refresh => {
            try_presign_refresh_tokens(
                caps,
                registered,
                &record,
                requested_scope.as_ref(),
                requested_audience.as_ref(),
                requested_authorization_details.as_ref(),
                dpop_jkt.as_ref(),
                presented_cert_thumbprint.as_ref(),
                confirmation.as_ref(),
                next_token_id,
                access_expires_at,
            )
            .await?
        }
        _ => None,
    };

    let request = RotationRequest::new(
        presented_hash,
        registered.id().clone(),
        requested_scope.clone(),
        TokenHash::from_refresh_token(&next_refresh),
        TokenHash::from_token_id(&next_token_id),
        access_expires_at,
        caps.now,
    )
    .with_requested_audience(requested_audience.clone())
    .with_requested_authorization_details(requested_authorization_details.clone())
    .with_presented_dpop_jkt(dpop_jkt)
    .with_presented_cert_thumbprint(presented_cert_thumbprint)
    .with_next_access_confirmation(confirmation.clone());

    let rotated = match caps
        .grants
        .rotate(request)
        .await
        .map_err(|_| Fault::unavailable("grants"))?
    {
        Rotation::Unknown => return Ok(Decision::denied(INVALID_GRANT, audit)),
        Rotation::ClientMismatch(grant) => {
            audit.push(AuditEvent::client_mismatch(&grant));
            return Ok(Decision::denied(INVALID_GRANT, audit));
        }
        Rotation::ScopeExceeded(grant) => {
            audit.push(AuditEvent::scope_exceeded(&grant));
            return Ok(Decision::denied(INVALID_SCOPE, audit));
        }
        Rotation::AudienceExceeded(_) => {
            return Ok(Decision::denied(INVALID_TARGET, audit));
        }
        Rotation::AuthorizationDetailsExceeded(_) => {
            audit.push(AuditEvent::authorization_details_refused(registered.id()));
            return Ok(Decision::denied(
                ProtocolError::new(ErrorCode::InvalidAuthorizationDetails),
                audit,
            ));
        }
        Rotation::DpopKeyMismatch(_) => {
            audit.push(AuditEvent::dpop_proof_rejected());
            return Ok(Decision::denied(INVALID_DPOP_PROOF, audit));
        }
        Rotation::CertThumbprintMismatch(_) => {
            audit.push(AuditEvent::mtls_client_auth_failed());
            return Ok(Decision::denied(INVALID_GRANT, audit));
        }
        Rotation::Expired(grant) => {
            audit.push(AuditEvent::refresh_token_expired(&grant));
            return Ok(Decision::denied(INVALID_GRANT, audit));
        }
        Rotation::Replayed(grant) => {
            audit.push(AuditEvent::refresh_token_replayed(&grant));
            audit.push(AuditEvent::grant_revoked(
                &grant,
                RevocationReason::RefreshTokenReplayed,
            ));
            return Ok(Decision::denied(INVALID_GRANT, audit));
        }
        Rotation::Duplicate => {
            return Err(Fault::invariant(
                "a freshly minted replacement token digest collided with an existing record",
            ));
        }
        Rotation::Rotated(rotated) => rotated,
    };

    let effective_scope = requested_scope
        .as_ref()
        .unwrap_or_else(|| rotated.consent().scopes());
    let effective_audience = requested_audience
        .as_ref()
        .unwrap_or_else(|| rotated.consent().audience());
    let effective_authorization_details = requested_authorization_details
        .as_ref()
        .or_else(|| rotated.consent().authorization_details());

    let (access_token, id_token) = match pre_signed {
        Some(signed) => {
            if signed.principal_id != *rotated.consent().principal()
                || signed.consent_scopes != *rotated.consent().scopes()
                || signed.consent_audience != *rotated.consent().audience()
                || signed.consent_details.as_ref() != rotated.consent().authorization_details()
                || signed.auth_time != rotated.auth_time()
                || signed.auth_strength != rotated.auth_strength()
            {
                return Err(Fault::invariant(
                    "the grant store returned inconsistent consent metadata between resolve and rotate",
                ));
            }
            (signed.access_token, signed.id_token)
        }
        None => {
            // OpenID Connect Core 1.0 section 12.2: refresh responses with
            // `openid` in the effective scope emit a refreshed ID token
            // preserving original `auth_time` and omitting `nonce`.
            sign_interactive_pair(
                caps,
                InteractiveSigningInput {
                    principal_id: rotated.consent().principal(),
                    client_id: rotated.consent().client(),
                    audience: effective_audience,
                    effective_scope,
                    authorization_details: effective_authorization_details,
                    auth_time: rotated.auth_time(),
                    auth_strength: rotated.auth_strength(),
                    nonce: None,
                    token_id: next_token_id,
                    access_expires_at,
                    confirmation: confirmation.as_ref(),
                },
            )
            .await?
        }
    };

    audit.push(AuditEvent::refresh_token_rotated(
        rotated.grant_id(),
        rotated.consent().client(),
    ));
    audit.push(AuditEvent::token_issued_for(
        rotated.grant_id(),
        rotated.consent().client(),
    ));

    let mut response = TokenResponse::new(
        access_token,
        lifetime,
        Some(effective_scope.clone()),
        Some(next_refresh),
    )
    .with_authorization_details(effective_authorization_details.cloned());
    if let Some(fresh_nonce) = dpop_nonce {
        response = response.with_dpop(fresh_nonce);
    }

    if let Some(id_token) = id_token {
        response = response.with_id_token(id_token);
        audit.push(AuditEvent::id_token_issued_for(
            rotated.grant_id(),
            rotated.consent().client(),
        ));
    }

    Ok(Decision::granted(TokenOutcome::Issued(response), audit))
}

/// Pre-signed replacement access token and optional refreshed ID token held
/// across [`crate::Grants::rotate`] alongside the immutable consent snapshot
/// used to produce them.
struct PreSignedRefreshTokens {
    principal_id: PrincipalId,
    consent_scopes: Scope,
    consent_audience: Audience,
    consent_details: Option<AuthorizationDetails>,
    auth_time: Timestamp,
    auth_strength: AuthStrength,
    access_token: AccessToken,
    id_token: Option<IdToken>,
}

/// Pre-signs replacement tokens for an active refresh token record when all
/// rotation preconditions pass. Returns `Ok(None)` without signing when any
/// precondition fails so `Grants::rotate` produces the authoritative denial or
/// replay revocation.
#[allow(clippy::too_many_arguments)]
async fn try_presign_refresh_tokens(
    caps: &CoreTokenCaps<'_>,
    registered: &Client,
    record: &crate::grant::TokenRecord,
    requested_scope: Option<&Scope>,
    requested_audience: Option<&Audience>,
    requested_authorization_details: Option<&AuthorizationDetails>,
    dpop_jkt: Option<&crate::key::JwkThumbprint>,
    presented_cert_thumbprint: Option<&crate::mtls::CertThumbprint>,
    confirmation: Option<&ConfirmationClaim>,
    next_token_id: TokenId,
    access_expires_at: Timestamp,
) -> Result<Option<PreSignedRefreshTokens>, Fault> {
    let TokenSubject::Principal(principal_id) = record.subject() else {
        return Ok(None);
    };
    let (Some(auth_time), Some(auth_strength)) = (record.auth_time(), record.auth_strength())
    else {
        return Ok(None);
    };
    if record.client() != registered.id() || !record.is_live_at(caps.now) {
        return Ok(None);
    }
    if let Some(requested) = requested_scope
        && !requested.is_subset_of(record.scopes())
    {
        return Ok(None);
    }
    if let Some(requested) = requested_audience
        && !requested.is_subset_of(record.audience())
    {
        return Ok(None);
    }
    if let Some(requested) = requested_authorization_details {
        let covered = record
            .authorization_details()
            .is_some_and(|granted| requested.is_subset_of(granted));
        if !covered {
            return Ok(None);
        }
    }
    let effective_audience = requested_audience.unwrap_or_else(|| record.audience());
    let effective_details =
        requested_authorization_details.or_else(|| record.authorization_details());
    if let Some(details) = effective_details
        && details
            .validate_locations_against(effective_audience)
            .is_err()
    {
        return Ok(None);
    }
    match record.confirmation() {
        Some(ConfirmationClaim::DpopJkt(expected_jkt)) if dpop_jkt != Some(expected_jkt) => {
            return Ok(None);
        }
        Some(ConfirmationClaim::CertThumbprint(expected_thumb))
            if presented_cert_thumbprint != Some(expected_thumb) =>
        {
            return Ok(None);
        }
        _ => {}
    }

    let effective_scope = requested_scope.unwrap_or_else(|| record.scopes());
    let (access_token, id_token) = sign_interactive_pair(
        caps,
        InteractiveSigningInput {
            principal_id,
            client_id: record.client(),
            audience: effective_audience,
            effective_scope,
            authorization_details: effective_details,
            auth_time,
            auth_strength,
            nonce: None,
            token_id: next_token_id,
            access_expires_at,
            confirmation,
        },
    )
    .await?;

    Ok(Some(PreSignedRefreshTokens {
        principal_id: principal_id.clone(),
        consent_scopes: record.scopes().clone(),
        consent_audience: record.audience().clone(),
        consent_details: record.authorization_details().cloned(),
        auth_time,
        auth_strength,
        access_token,
        id_token,
    }))
}

/// Validated interactive grant claims used to sign an `at+jwt` access token
/// and an optional paired OpenID Connect ID token.
struct InteractiveSigningInput<'a> {
    principal_id: &'a PrincipalId,
    client_id: &'a crate::client::ClientIdentifier,
    audience: &'a Audience,
    effective_scope: &'a Scope,
    authorization_details: Option<&'a AuthorizationDetails>,
    auth_time: Timestamp,
    auth_strength: AuthStrength,
    nonce: Option<&'a crate::session::Nonce>,
    token_id: TokenId,
    access_expires_at: Timestamp,
    confirmation: Option<&'a ConfirmationClaim>,
}

/// Signs an interactive `at+jwt` access token and, when `openid` is in
/// `effective_scope`, the paired OpenID Connect ID token preserving
/// `auth_time`, `auth_strength`, and optional `nonce` (present on initial code
/// exchange and omitted on refresh per OpenID Connect Core 1.0 section 12.2).
async fn sign_interactive_pair(
    caps: &CoreTokenCaps<'_>,
    claims: InteractiveSigningInput<'_>,
) -> Result<(AccessToken, Option<IdToken>), Fault> {
    let subject = TokenSubject::Principal(claims.principal_id.clone());
    let input = jwt::access_token_signing_input(&AccessTokenClaims {
        subject: &subject,
        client_id: claims.client_id,
        audience: claims.audience,
        effective_scope: claims.effective_scope,
        authorization_details: claims.authorization_details,
        auth_time: Some(claims.auth_time),
        auth_strength: Some(claims.auth_strength),
        token_id: claims.token_id,
        issuer: caps.issuer,
        key: caps.key.key_id(),
        algorithm: caps.key.algorithm(),
        issued_at: caps.now,
        expires_at: claims.access_expires_at,
        confirmation: claims.confirmation,
        actor_chain: None,
    })?;
    let signature = caps
        .signer
        .sign(caps.key.key_id().clone(), SigningInput::new(input.clone()))
        .await
        .map_err(|_| Fault::unavailable("signer"))?;
    let access_token = AccessToken::new(format!("{input}.{}", signature.to_base64url()));

    let id_token = if claims.effective_scope.contains("openid") {
        let id_expires_at = caps
            .now
            .checked_add(caps.policy.identifier_token_lifetime())
            .ok_or(Fault::invariant(
                "the identifier token expiry leaves the representable range",
            ))?;
        let at_hash = jwt::compute_at_hash(caps.key.algorithm(), access_token.as_str());
        let id_input = jwt::id_token_signing_input(&IdTokenClaims {
            issuer: caps.issuer,
            subject: claims.principal_id,
            client_id: claims.client_id,
            key: caps.key.key_id(),
            algorithm: caps.key.algorithm(),
            issued_at: caps.now,
            expires_at: id_expires_at,
            auth_time: claims.auth_time,
            auth_strength: claims.auth_strength,
            nonce: claims.nonce,
            at_hash: Some(&at_hash),
        })?;
        let id_signature = caps
            .signer
            .sign(
                caps.key.key_id().clone(),
                SigningInput::new(id_input.clone()),
            )
            .await
            .map_err(|_| Fault::unavailable("signer"))?;
        Some(IdToken::new(format!(
            "{id_input}.{}",
            id_signature.to_base64url()
        )))
    } else {
        None
    };

    Ok((access_token, id_token))
}

#[cfg(test)]
mod tests;
