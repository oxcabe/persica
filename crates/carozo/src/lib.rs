//! Domain model, JOSE, protocol state machines, policy evaluation, and every
//! port trait.
//!
//! # Purity invariant
//!
//! This crate performs no input and no output. It reaches no clock, no
//! environment variable, no file system, no socket, and no entropy source.
//! Time, randomness, and storage arrive as explicit parameters, and the
//! `clippy::disallowed_methods` lint with the list in `clippy.toml` denies
//! every ambient call that would break this invariant.
//!
//! # Two Result Channels
//!
//! A protocol denial and an infrastructure failure are different outcomes, and
//! they travel on different channels. [`Outcome`] carries a granted value or a
//! [`ProtocolError`], which is a code that the specification defines. [`Fault`]
//! carries an unreachable capability or a violated invariant. The second type
//! has no serialization, so an adapter cannot render it into a response, and
//! the first type carries no free text, so it cannot disclose an internal
//! detail.
//!
//! A driving port returns a [`Decision`] or a [`Fault`]. The decision carries
//! the outcome and the ordered [`AuditTrail`] together, and the fault carries an
//! unreachable capability or a violated invariant. A protocol denial is an
//! outcome and never a fault, and an unreachable capability is a fault and
//! never an outcome. The core returns security events as values and never
//! writes them.
//!
//! # Module Layout
//!
//! Each module is private, and the crate root re-exports its items. Every type
//! has one public path.
//!
//! | Module | Contents |
//! | --- | --- |
//! | `admin` | `AdminTokenError`, `AdminTokenHash`, `ClientPutResult`, `ClientStatusUpdateResult`, `ClientWriteOutcome`, `PasskeySummary`, `PrincipalFactors`, `PrincipalPutResult`, `PrincipalWriteOutcome`, `TrustedIssuerPutResult`, `TrustedIssuerWriteOutcome`, `clear_lockout`, `delete_client`, `delete_passkey`, `delete_principal`, `delete_totp`, `delete_trusted_issuer`, `get_client`, `get_principal`, `get_trusted_issuer`, `list_clients`, `list_factors`, `list_principals`, `list_trusted_issuers`, `put_client`, `put_principal`, `put_trusted_issuer`, `query_audit`, `register_client`, `register_principal`, `register_trusted_issuer`, `set_client_status`, `update_client_jwks` |
//! | `audience` | `Audience`, `AudienceError`, `ResourceUri` |
//! | `audit` | `AuditEvent`, `AuditEventKind`, `AuditPage`, `AuditQuery`, `AuditQueryError`, `AuditRecord`, `AuditTrail`, `DEFAULT_AUDIT_QUERY_LIMIT`, `Decision`, `MAX_AUDIT_QUERY_LIMIT`, `RateLimitSurface`, `RefusalReason`, `RevocationReason` |
//! | `authorization_details` | `AUTHORIZATION_DETAILS_FIELD`, `AuthorizationDetail`, `AuthorizationDetailType`, `AuthorizationDetails`, `AuthorizationDetailsError`, `BoundedJsonValue`, `BoundedJsonValueRef`, `EmptyAuthorizationError`, `GrantedPermissions`, `MAX_AUTHZ_DETAILS_BYTES`, `MAX_AUTHZ_DETAILS_ITEMS`, `MAX_EXTENSION_KEYS`, `MAX_FIELD_ITEMS`, `MAX_JSON_DEPTH`, `MAX_STRING_BYTES`, `MAX_TYPE_BYTES` |
//! | `authorize` | `AuthorizationError`, `AuthorizationPost`, `AuthorizationRequest`, `AuthorizeForm`, `AuthorizeOutcome`, `ConsentOutcome`, `ConsentPrompt`, `ConsentRedirect`, `DECISION_FIELD`, `begin`, `begin_parsed`, `decide` |
//! | `caps` | `AdminAuditCaps`, `AdminClientStatusCaps`, `AdminClientsCaps`, `AdminLockoutCaps`, `AdminPrincipalsCaps`, `AdminTrustedIssuersCaps`, `AuthorizeCaps`, `ClientAuthCaps`, `ConsentCaps`, `CoreTokenCaps`, `FederationCaps`, `LogoutCaps`, `MetadataCaps`, `ParCaps`, `SigninCaps`, `TokenCaps`, `TokenValidationCaps`, `TotpEnrollCaps`, `UserinfoCaps`, `WebAuthnAuthCaps`, `WebAuthnEnrollCaps` |
//! | `cbor` | `CborError`, `CborValue`, `MAX_CBOR_BYTES`, `MAX_CBOR_DEPTH`, `MAX_CBOR_ITEMS`, `decode_cbor_exact`, `decode_cbor_prefix`, `encode_cbor` |
//! | `cimd` | `CimdPolicy`, `MAX_CIMD_DOCUMENT_BYTES`, `parse_metadata_document` |
//! | `client` | `AllowedGrants`, `AllowedGrantsError`, `CLIENT_ID_MAX_LENGTH`, `Client`, `ClientAuth`, `ClientConfigError`, `ClientGrant`, `ClientId`, `ClientIdError`, `ClientIdentifier`, `ClientLifecycle`, `ClientMetadataUrl`, `ClientMetadataUrlError`, `ClientOrigin`, `ClientSecretError`, `ClientSecretHash`, `ClientSpec`, `ClientStatus`, `ClientType`, `DelegationPolicy`, `DelegationPolicyError`, `IdJagTarget`, `IdJagTargetError`, `MAX_CLIENT_AUTHZ_DETAILS_TYPES`, `MAX_CLIENT_METADATA_URL_BYTES`, `MAX_DELEGATION_ACTOR_DEPTH`, `MAX_DELEGATION_SUBJECT_ISSUERS`, `MAX_ID_JAG_LIFETIME_SECONDS`, `MAX_ID_JAG_TARGETS`, `MAX_OWNER_CONTACT_BYTES`, `MAX_WORKLOAD_TOKENS_PER_MINUTE`, `OwnerContact`, `OwnerContactError`, `TokenBindingPolicy`, `WorkloadGovernance`, `WorkloadGovernanceError` |
//! | `client_auth` | `CLIENT_ASSERTION_FIELD`, `CLIENT_ASSERTION_TYPE_FIELD`, `CLIENT_ASSERTION_TYPE_JWT_BEARER`, `ClientAuthOutcome`, `ClientAuthPolicy`, `authenticate_client` |
//! | `client_credentials` | `GRANT_TYPE_CLIENT_CREDENTIALS`, `issue_client_credentials` |
//! | `cose` | `COSE_ALG_EDDSA`, `COSE_ALG_ES256`, `CoseKeyError`, `PasskeyAlgorithm`, `PasskeyPublicKey`, `parse_cose_key`, `parse_cose_key_prefix` |
//! | `digest` | `CodeHash`, `DIGEST_LENGTH`, `ParHandleHash`, `ReplayJtiHash`, `SessionHash`, `TokenHash` |
//! | `discovery` | `DiscoveryDocument`, `MtlsEndpointAliases`, `discover` |
//! | `dpop` | `DPOP_NONCE_ENCODED_LEN`, `DPOP_NONCE_KEY_BYTES`, `DPOP_NONCE_KEY_ENCODED_LEN`, `DPOP_PROOF_TYPE_HEADER`, `DpopHttpMethod`, `DpopNonce`, `DpopNonceKey`, `DpopNonceKeyError`, `DpopNonceSurface`, `DpopVerificationContext`, `DpopVerificationError`, `VerifiedDpopProof`, `compute_ath`, `mint_dpop_nonce`, `nonce_bucket_seconds`, `normalize_htu`, `verify_dpop_nonce` |
//! | `entropy` | `AUTHORIZATION_CODE_LENGTH`, `AuthorizationCode`, `CodeError`, `CsrfToken`, `CsrfTokenError`, `Entropy`, `IDENTIFIER_LENGTH`, `REFRESH_TOKEN_LENGTH`, `RefreshToken`, `RefreshTokenError`, `TokenId`, `TokenIdError` |
//! | `external_key` | `ExternalAlgorithm`, `ExternalKeyError`, `ExternalKeyMaterial`, `ExternalKeySet`, `ExternalPublicKey`, `MAX_EXTERNAL_JWKS_BYTES`, `MAX_EXTERNAL_JWKS_KEYS`, `MAX_EXTERNAL_JWKS_RAW_ENTRIES` |
//! | `fault` | `Fault`, `Unavailable` |
//! | `federation` | `DEFAULT_EXTERNAL_MAX_TOKEN_AGE_SECONDS`, `ExternalAllowedGrants`, `ExternalGrant`, `ExternalIssuerUrl`, `ExternalKeySource`, `ExternalReplayPolicy`, `ExternalUrlError`, `FederatedWorkloadBinding`, `HttpsEndpointUrl`, `KeyFetchMode`, `MAX_ACCEPTED_AUDIENCES`, `MAX_ALLOWED_EXTERNAL_ALGORITHMS`, `MAX_EXTERNAL_CLAIM_BYTES`, `MAX_EXTERNAL_MAX_TOKEN_AGE_SECONDS`, `MAX_EXTERNAL_URL_BYTES`, `MAX_SUBJECT_RULES`, `MIN_EXTERNAL_MAX_TOKEN_AGE_SECONDS`, `SubjectMatchError`, `SubjectMatchRule`, `SubjectMatchRuleRef`, `TrustedIssuer`, `TrustedIssuerError`, `TrustedIssuerId`, `TrustedIssuerIdError`, `TrustedIssuerSpec` |
//! | `grant` | `ActorChain`, `ActorChainError`, `ActorClaim`, `ClientTokenGrant`, `CodeBinding`, `Consent`, `FederatedSubject`, `FederatedSubjectError`, `Grant`, `GrantId`, `GrantKind`, `Issuance`, `IssuedRefreshToken`, `IssuedTokens`, `MAX_ACTOR_DEPTH`, `MAX_ACTOR_SUBJECT_BYTES`, `NonInteractiveGrantKind`, `Redemption`, `ReplayJtiKind`, `ReplayOutcome`, `RotatedGrant`, `Rotation`, `RotationEvaluation`, `RotationRequest`, `TokenKind`, `TokenLookup`, `TokenRecord`, `TokenSubject` |
//! | `introspect` | `ActiveTokenInfo`, `IntrospectionResponse`, `introspect` |
//! | `issuer` | `Endpoint`, `Issuer`, `IssuerError` |
//! | `jwt` | `CLIENT_ASSERTION_TYPE_HEADER`, `ExternalAssertionError`, `ID_JAG_TYPE_HEADER`, `MAX_CLIENT_ASSERTION_LIFETIME_SECS`, `TokenVerificationError`, `VerifiedAccessToken`, `VerifiedClientAssertion`, `VerifiedExternalAssertion`, `VerifiedIdJagAssertion`, `VerifiedIdToken`, `VerifiedIdTokenHint`, `compute_at_hash` |
//! | `jwt_bearer` | `ASSERTION_FIELD`, `GRANT_TYPE_JWT_BEARER`, `issue_jwt_bearer` |
//! | `key` | `ActiveSigningKey`, `Algorithm`, `ClientPublicKey`, `ClientPublicKeySet`, `JWK_THUMBPRINT_LENGTH`, `JwkError`, `JwkThumbprint`, `JwkThumbprintError`, `KeyEntry`, `KeyId`, `KeyIdError`, `KeyRing`, `KeyRingError`, `KeySetError`, `KeyStatus`, `MAX_CLIENT_JWKS_BYTES`, `MAX_CLIENT_JWKS_KEYS`, `PRIVATE_JWK_MEMBERS`, `PublicKey`, `PublicKeyMaterial`, `PublicKeySet` |
//! | `logout` | `ID_TOKEN_HINT_FIELD`, `LOGOUT_DECISION_FIELD`, `LOGOUT_TOKEN_FIELD`, `LogoutOutcome`, `LogoutPrompt`, `LogoutRedirect`, `POST_LOGOUT_REDIRECT_URI_FIELD`, `STATE_FIELD`, `begin_logout`, `begin_logout_form`, `confirm_logout` |
//! | `mfa` | `ACR_VALUES_FIELD`, `Acr`, `AcrValues`, `AcrValuesError`, `Amr`, `AuthMethod`, `AuthStrength`, `ChallengeId`, `MAX_ACR_VALUES_BYTES`, `MAX_ACR_VALUES_COUNT`, `PendingChallenge`, `RECOVERY_CODE_COUNT`, `RecoveryCode`, `RecoveryCodeHash`, `RecoveryCodeOutcome`, `TotpCode`, `TotpFactor`, `TotpFactorSummary`, `TotpHash`, `TotpSecret`, `TotpStepOutcome`, `TotpStoreOutcome`, `WebAuthnChallenge` |
//! | `mtls` | `CERT_THUMBPRINT_BYTES`, `CERT_THUMBPRINT_ENCODED_LEN`, `CertThumbprint`, `CertThumbprintError`, `CertThumbprintSetError`, `CertTrust`, `ClientCertThumbprintSet`, `ConfirmationClaim`, `GeneralPkiAttrs`, `MAX_CLIENT_CERT_THUMBPRINTS`, `MAX_MTLS_SUBJECT_BYTES`, `MAX_SPIFFE_ID_BYTES`, `MAX_SPIFFE_TRUST_DOMAIN_BYTES`, `MtlsSubjectError`, `PresentedClientCert`, `SpiffeId`, `SpiffeIdError`, `TlsClientAuthSubject`, `TlsClientAuthSubjectRef` |
//! | `outcome` | `ErrorCode`, `Outcome`, `ProtocolError` |
//! | `par` | `DPOP_JKT_FIELD`, `PAR_HANDLE_BYTES`, `PAR_REQUEST_URI_PREFIX`, `ParLookup`, `ParOutcome`, `ParRequestUri`, `ParRequestUriError`, `ParResponse`, `PushedAuthorization`, `REQUEST_OBJECT_FIELD`, `REQUEST_URI_FIELD`, `push_authorization_request` |
//! | `policy` | `Argon2Params` (re-exported from `carozo_crypto`), `DEFAULT_DPOP_NONCE_LIFETIME_SECONDS`, `DEFAULT_LOCKOUT_DURATION_SECONDS`, `DEFAULT_LOCKOUT_MAX_ATTEMPTS`, `DEFAULT_LOCKOUT_WINDOW_SECONDS`, `DEFAULT_PAR_REQUEST_LIFETIME_SECONDS`, `DpopNonceLifetimeError`, `LockoutPolicy`, `LockoutPolicyError`, `MAX_DPOP_NONCE_LIFETIME_SECONDS`, `MAX_LOCKOUT_MAX_ATTEMPTS`, `MAX_LOCKOUT_SECONDS`, `MAX_PAR_REQUEST_LIFETIME_SECONDS`, `MIN_DPOP_NONCE_LIFETIME_SECONDS`, `MIN_PAR_REQUEST_LIFETIME_SECONDS`, `ParLifetimeError`, `Policy`, `PolicyLifetimes` |
//! | `port` | `AdmissionRequest`, `AttemptLimiter`, `Attempts`, `AuditSink`, `ChallengeStore`, `CimdRejectionReason`, `ClientAdmin`, `ClientLookup`, `ClientMetadataResolution`, `ClientMetadataResolver`, `ClientPutOutcome`, `Creation`, `CredentialCheck`, `CredentialStore`, `DEFAULT_LIST_LIMIT`, `Deletion`, `ExternalKeyDirectory`, `Grants`, `JwksUpdateOutcome`, `KeyDirectory`, `MAX_LIST_LIMIT`, `ParStore`, `ParkedSignInStatus`, `PasskeyStore`, `PortFuture`, `PrincipalAdmin`, `PrincipalLookup`, `PrincipalPutOutcome`, `QuotaLimiter`, `QuotaOutcome`, `RandomSource`, `Recognized`, `ReplayStore`, `Retrieved`, `Sessions`, `Signer`, `StatusUpdateOutcome`, `TotpStore`, `TrustedIssuerAdmin`, `TrustedIssuerPutOutcome`, `TrustedIssuers`, `Verdict` |
//! | `principal` | `CredentialVerifier`, `EmailClaim`, `Principal`, `PrincipalId`, `PrincipalIdError`, `PrincipalName`, `PrincipalNameError`, `PrincipalProfile`, `ProfileError`, `VerifierError` |
//! | `redirect` | `Redirect`, `RedirectError`, `RegisteredRedirects` |
//! | `revoke` | `HINT_ACCESS_TOKEN`, `HINT_REFRESH_TOKEN`, `TOKEN_FIELD`, `TOKEN_TYPE_HINT_FIELD`, `revoke` |
//! | `scope` | `DiscoveryScopes`, `DiscoveryScopesError`, `MAX_DISCOVERY_TOKENS`, `Scope`, `ScopeError` |
//! | `secret` | `Secret` |
//! | `session` | `AuthContext`, `CODE_CHALLENGE_METHOD_S256`, `Challenge`, `ChallengeError`, `ClientState`, `CodeVerifier`, `CodeVerifierError`, `MaxAge`, `MaxAgeError`, `Nonce`, `NonceError`, `ParkedHandle`, `ParkedHandleError`, `ParkedRequest`, `ParkedStep`, `PromptError`, `PromptSet`, `Session`, `SessionId`, `StateError` |
//! | `signature` | `SIGNATURE_LENGTH`, `Signature`, `SignatureError`, `SigningInput` |
//! | `signin` | `ConsentView`, `HANDLE_FIELD`, `MAX_PASSWORD_BYTES`, `PASSWORD_FIELD`, `SigninOutcome`, `TOTP_FIELD`, `USERNAME_FIELD`, `submit` |
//! | `time` | `Lifetime`, `Timestamp`, `from_numeric_date`, `to_numeric_date` |
//! | `token` | `AccessToken`, `CLIENT_ID_FIELD`, `CODE_FIELD`, `CODE_VERIFIER_FIELD`, `GRANT_TYPE_FIELD`, `IdToken`, `REDIRECT_URI_FIELD`, `REFRESH_TOKEN_FIELD`, `RESOURCE_FIELD`, `SCOPE_FIELD`, `TOKEN_TYPE_BEARER`, `TOKEN_TYPE_DPOP`, `TOKEN_TYPE_NA`, `TokenOutcome`, `TokenResponse`, `TokenType`, `exchange` |
//! | `token_exchange` | `ACTOR_TOKEN_FIELD`, `ACTOR_TOKEN_TYPE_FIELD`, `GRANT_TYPE_TOKEN_EXCHANGE`, `REQUESTED_TOKEN_TYPE_FIELD`, `SUBJECT_TOKEN_FIELD`, `SUBJECT_TOKEN_TYPE_FIELD`, `TOKEN_TYPE_ACCESS_TOKEN`, `TOKEN_TYPE_ID_JAG`, `TOKEN_TYPE_ID_TOKEN`, `TOKEN_TYPE_JWT`, `exchange_token` |
//! | `totp` | `TotpEnrollBeginOutcome`, `TotpEnrollConfirmOutcome`, `TotpEnrollmentChallenge`, `begin_enrollment`, `confirm_enrollment` |
//! | `uri` | `MAX_ORIGIN_BYTES`, `OriginError`, `ParsedUri`, `UriError`, `parse_absolute_uri`, `parse_canonical_origin` |
//! | `userinfo` | `UserinfoChallengeScheme`, `UserinfoClaims`, `UserinfoCredentials`, `UserinfoError`, `UserinfoOutcome`, `userinfo` |
//! | `webauthn` | `MAX_ALLOWED_ORIGINS`, `MAX_AUTHENTICATOR_DATA_BYTES`, `MAX_CLIENT_DATA_JSON_BYTES`, `MAX_CREDENTIAL_ID_BYTES`, `MAX_PASSKEY_LABEL_CHARS`, `MAX_RP_NAME_BYTES`, `PasskeyCredential`, `PasskeyCredentialId`, `SignCountOutcome`, `UserVerificationRequirement`, `VerifiedAssertion`, `VerifiedRegistration`, `WebAuthnAuthBeginOutcome`, `WebAuthnAuthFinishInput`, `WebAuthnAuthFinishOutcome`, `WebAuthnAuthOptions`, `WebAuthnError`, `WebAuthnPolicy`, `WebAuthnPolicyError`, `WebAuthnRegBeginOutcome`, `WebAuthnRegFinishInput`, `WebAuthnRegFinishOutcome`, `WebAuthnRegOptions`, `begin_authentication`, `begin_registration`, `finish_authentication`, `finish_registration`, `verify_authentication_response`, `verify_client_data`, `verify_registration_response` |
//! | `wire` | `Form`, `MAX_FORM_BYTES`, `MAX_NAME_LENGTH`, `MAX_PAIRS`, `MAX_REPEATED_VALUES`, `MAX_VALUE_LENGTH`, `WireError` |
//!
//! # Worked Example
//!
//! The slice below builds a capability context, publishes a key set, and
//! returns a decision that carries the event which explains it.
//!
//! ```
//! use carozo::{
//!     Algorithm, AuditEvent, AuditTrail, Decision, DiscoveryScopes, Issuer, KeyDirectory, KeyId,
//!     Lifetime, MetadataCaps, Policy, PolicyLifetimes, PortFuture, PublicKey, PublicKeySet, Scope,
//! };
//!
//! struct FixtureKeys(PublicKeySet);
//!
//! impl KeyDirectory for FixtureKeys {
//!     fn keys(&self) -> PortFuture<'_, PublicKeySet> {
//!         let keys = self.0.clone();
//!         Box::pin(async move { Ok(keys) })
//!     }
//! }
//!
//! const P256_GX: [u8; 32] = [
//!     0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
//!     0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
//!     0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0,
//!     0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
//! ];
//! const P256_GY: [u8; 32] = [
//!     0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b,
//!     0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
//!     0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce,
//!     0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
//! ];
//! let key_id = KeyId::parse("2026-11-signing").expect("a valid identifier");
//! let key = PublicKey::es256(key_id, P256_GX, P256_GY).expect("a valid P-256 key");
//! let keys = PublicKeySet::single(key);
//! let issuer = Issuer::parse("https://issuer.example").expect("an https issuer");
//! let directory = FixtureKeys(keys.clone());
//! let scopes = DiscoveryScopes::from_scope(&Scope::parse("example:read").expect("a valid scope"));
//! let policy = Policy::new(PolicyLifetimes {
//!     access_token: Lifetime::from_millis(900_000),
//!     refresh_token: Lifetime::from_millis(86_400_000),
//!     authorization_code: Lifetime::from_millis(60_000),
//!     identifier_token: Lifetime::from_millis(300_000),
//!     parked_request: Lifetime::from_millis(300_000),
//!     session: Lifetime::from_millis(3_600_000),
//! });
//! let caps = MetadataCaps {
//!     issuer: &issuer,
//!     keys: &directory,
//!     scopes: &scopes,
//!     policy: &policy,
//!     mtls_issuer: None,
//!     authorization_details_types: &[],
//! };
//! assert_eq!(caps.issuer.to_string(), "https://issuer.example");
//! assert_eq!(caps.issuer.path(), "");
//!
//! let mut audit = AuditTrail::empty();
//! audit.push(AuditEvent::key_set_published(&keys));
//! let decision = Decision::granted("published", audit);
//! assert!(decision.outcome.is_granted());
//! assert_eq!(decision.audit.len(), 1);
//! ```

#![forbid(unsafe_code)]

mod admin;
mod audience;
mod audit;
mod authorization_details;
mod authorize;
mod caps;
mod cbor;
mod cimd;
mod client;
mod client_auth;
mod client_credentials;
mod cose;
mod digest;
mod discovery;
mod dpop;
mod entropy;
mod external_key;
mod fault;
mod federation;
mod grant;
mod introspect;
mod issuer;
mod json_strict;
mod jwt;
mod jwt_bearer;
mod key;
mod logout;
mod mfa;
mod mtls;
mod outcome;
mod par;
mod policy;
mod port;
mod principal;
mod redirect;
mod revoke;
mod scope;
mod secret;
mod session;
mod signature;
mod signin;
#[cfg(test)]
mod test_support;
mod time;
mod token;
mod token_exchange;
mod totp;
mod uri;
mod userinfo;
mod webauthn;
mod wire;

pub use admin::{
    AdminTokenError, AdminTokenHash, ClientPutResult, ClientStatusUpdateResult, ClientWriteOutcome,
    PasskeySummary, PrincipalFactors, PrincipalPutResult, PrincipalWriteOutcome,
    TrustedIssuerPutResult, TrustedIssuerWriteOutcome, clear_lockout, delete_client,
    delete_passkey, delete_principal, delete_totp, delete_trusted_issuer, get_client,
    get_principal, get_trusted_issuer, list_clients, list_factors, list_principals,
    list_trusted_issuers, put_client, put_principal, put_trusted_issuer, query_audit,
    register_client, register_principal, register_trusted_issuer, set_client_status,
    update_client_jwks,
};
pub use audience::{Audience, AudienceError, ResourceUri};
pub use audit::{
    AuditEvent, AuditEventKind, AuditPage, AuditQuery, AuditQueryError, AuditRecord, AuditTrail,
    DEFAULT_AUDIT_QUERY_LIMIT, Decision, MAX_AUDIT_QUERY_LIMIT, RateLimitSurface, RefusalReason,
    RevocationReason,
};
pub use authorization_details::{
    AUTHORIZATION_DETAILS_FIELD, AuthorizationDetail, AuthorizationDetailType,
    AuthorizationDetails, AuthorizationDetailsError, BoundedJsonValue, BoundedJsonValueRef,
    EmptyAuthorizationError, GrantedPermissions, MAX_AUTHZ_DETAILS_BYTES, MAX_AUTHZ_DETAILS_ITEMS,
    MAX_EXTENSION_KEYS, MAX_FIELD_ITEMS, MAX_JSON_DEPTH, MAX_STRING_BYTES, MAX_TYPE_BYTES,
};
pub use authorize::{
    AuthorizationError, AuthorizationPost, AuthorizationRequest, AuthorizeForm, AuthorizeOutcome,
    ConsentOutcome, ConsentPrompt, ConsentRedirect, DECISION_FIELD, begin, begin_parsed, decide,
    inspect_consent,
};
pub use caps::{
    AdminAuditCaps, AdminClientStatusCaps, AdminClientsCaps, AdminLockoutCaps, AdminPrincipalsCaps,
    AdminTrustedIssuersCaps, AuthorizeCaps, ClientAuthCaps, ConsentCaps, ConsentInspectCaps,
    CoreTokenCaps, FederationCaps, LogoutCaps, MetadataCaps, ParCaps, SigninCaps, TokenCaps,
    TokenValidationCaps, TotpEnrollCaps, UserinfoCaps, WebAuthnAuthCaps, WebAuthnEnrollCaps,
};
pub use carozo_crypto::{
    Argon2Params, RSA_MAX_EXPONENT, RSA_MAX_MODULUS_BITS, RSA_MIN_EXPONENT, RSA_MIN_MODULUS_BITS,
    RsaKeyError, RsaVerifyingKey,
};
pub use cbor::{
    CborError, CborValue, MAX_CBOR_BYTES, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS,
    decode_exact as decode_cbor_exact, decode_prefix as decode_cbor_prefix, encode as encode_cbor,
};
pub use cimd::{CimdPolicy, MAX_CIMD_DOCUMENT_BYTES, parse_metadata_document};
pub use client::{
    AllowedGrants, AllowedGrantsError, CLIENT_ID_MAX_LENGTH, Client, ClientAuth, ClientConfigError,
    ClientGrant, ClientId, ClientIdError, ClientIdentifier, ClientLifecycle, ClientMetadataUrl,
    ClientMetadataUrlError, ClientOrigin, ClientSecretError, ClientSecretHash, ClientSpec,
    ClientStatus, ClientType, DelegationPolicy, DelegationPolicyError, IdJagTarget,
    IdJagTargetError, MAX_CLIENT_AUTHZ_DETAILS_TYPES, MAX_CLIENT_METADATA_URL_BYTES,
    MAX_DELEGATION_ACTOR_DEPTH, MAX_DELEGATION_SUBJECT_ISSUERS, MAX_ID_JAG_LIFETIME_SECONDS,
    MAX_ID_JAG_TARGETS, MAX_OWNER_CONTACT_BYTES, MAX_WORKLOAD_TOKENS_PER_MINUTE, OwnerContact,
    OwnerContactError, TokenBindingPolicy, WorkloadGovernance, WorkloadGovernanceError,
};
pub use client_auth::{
    CLIENT_ASSERTION_FIELD, CLIENT_ASSERTION_TYPE_FIELD, CLIENT_ASSERTION_TYPE_JWT_BEARER,
    ClientAuthOutcome, ClientAuthPolicy, authenticate_client,
};
pub use client_credentials::{GRANT_TYPE_CLIENT_CREDENTIALS, issue_client_credentials};
pub use cose::{
    COSE_ALG_EDDSA, COSE_ALG_ES256, CoseKeyError, PasskeyAlgorithm, PasskeyPublicKey,
    parse_cose_key, parse_cose_key_prefix,
};
pub use digest::{CodeHash, DIGEST_LENGTH, ParHandleHash, ReplayJtiHash, SessionHash, TokenHash};
pub use discovery::{DiscoveryDocument, MtlsEndpointAliases, discover};
pub use dpop::{
    DPOP_NONCE_ENCODED_LEN, DPOP_NONCE_KEY_BYTES, DPOP_NONCE_KEY_ENCODED_LEN,
    DPOP_PROOF_TYPE_HEADER, DpopHttpMethod, DpopNonce, DpopNonceKey, DpopNonceKeyError,
    DpopNonceSurface, DpopVerificationContext, DpopVerificationError, VerifiedDpopProof,
    compute_ath, mint_nonce as mint_dpop_nonce, nonce_bucket_seconds, normalize_htu,
    verify_nonce as verify_dpop_nonce,
};
pub use entropy::{
    AUTHORIZATION_CODE_LENGTH, AuthorizationCode, CodeError, CsrfToken, CsrfTokenError, Entropy,
    IDENTIFIER_LENGTH, REFRESH_TOKEN_LENGTH, RefreshToken, RefreshTokenError, TokenId,
    TokenIdError,
};
pub use external_key::{
    ExternalAlgorithm, ExternalKeyError, ExternalKeyMaterial, ExternalKeySet, ExternalPublicKey,
    MAX_EXTERNAL_JWKS_BYTES, MAX_EXTERNAL_JWKS_KEYS, MAX_EXTERNAL_JWKS_RAW_ENTRIES,
};
pub use fault::{Fault, Unavailable};
pub use federation::{
    DEFAULT_EXTERNAL_MAX_TOKEN_AGE_SECONDS, ExternalAllowedGrants, ExternalGrant,
    ExternalIssuerUrl, ExternalKeySource, ExternalReplayPolicy, ExternalUrlError,
    FederatedWorkloadBinding, HttpsEndpointUrl, KeyFetchMode, MAX_ACCEPTED_AUDIENCES,
    MAX_ALLOWED_EXTERNAL_ALGORITHMS, MAX_EXTERNAL_CLAIM_BYTES, MAX_EXTERNAL_MAX_TOKEN_AGE_SECONDS,
    MAX_EXTERNAL_URL_BYTES, MAX_SUBJECT_RULES, MIN_EXTERNAL_MAX_TOKEN_AGE_SECONDS,
    SubjectMatchError, SubjectMatchRule, SubjectMatchRuleRef, TrustedIssuer, TrustedIssuerError,
    TrustedIssuerId, TrustedIssuerIdError, TrustedIssuerSpec,
};
pub use grant::{
    ActorChain, ActorChainError, ActorClaim, ClientTokenGrant, CodeBinding, Consent,
    FederatedSubject, FederatedSubjectError, Grant, GrantId, GrantKind, Issuance,
    IssuedRefreshToken, IssuedTokens, MAX_ACTOR_DEPTH, MAX_ACTOR_SUBJECT_BYTES,
    NonInteractiveGrantKind, Redemption, ReplayJtiKind, ReplayOutcome, RotatedGrant, Rotation,
    RotationEvaluation, RotationRequest, TokenKind, TokenLookup, TokenRecord, TokenSubject,
};
pub use introspect::{ActiveTokenInfo, IntrospectionResponse, introspect};
pub use issuer::{Endpoint, Issuer, IssuerError};
pub use jwt::{
    CLIENT_ASSERTION_TYPE_HEADER, ExternalAssertionError, ID_JAG_TYPE_HEADER,
    MAX_CLIENT_ASSERTION_LIFETIME_SECS, TokenVerificationError, VerifiedAccessToken,
    VerifiedClientAssertion, VerifiedExternalAssertion, VerifiedIdJagAssertion, VerifiedIdToken,
    VerifiedIdTokenHint, compute_at_hash,
};
pub use jwt_bearer::{ASSERTION_FIELD, GRANT_TYPE_JWT_BEARER, issue_jwt_bearer};
pub use key::{
    ActiveSigningKey, Algorithm, ClientPublicKey, ClientPublicKeySet, JWK_THUMBPRINT_LENGTH,
    JwkError, JwkThumbprint, JwkThumbprintError, KeyEntry, KeyId, KeyIdError, KeyRing,
    KeyRingError, KeySetError, KeyStatus, MAX_CLIENT_JWKS_BYTES, MAX_CLIENT_JWKS_KEYS,
    PRIVATE_JWK_MEMBERS, PublicKey, PublicKeyMaterial, PublicKeySet,
};
pub use logout::{
    ID_TOKEN_HINT_FIELD, LOGOUT_DECISION_FIELD, LOGOUT_TOKEN_FIELD, LogoutOutcome, LogoutPrompt,
    LogoutRedirect, POST_LOGOUT_REDIRECT_URI_FIELD, STATE_FIELD, begin_logout, begin_logout_form,
    confirm_logout,
};
pub use mfa::{
    ACR_VALUES_FIELD, Acr, AcrValues, AcrValuesError, Amr, AuthMethod, AuthStrength, ChallengeId,
    MAX_ACR_VALUES_BYTES, MAX_ACR_VALUES_COUNT, PendingChallenge, RECOVERY_CODE_COUNT,
    RecoveryCode, RecoveryCodeHash, RecoveryCodeOutcome, TotpCode, TotpFactor, TotpFactorSummary,
    TotpHash, TotpSecret, TotpStepOutcome, TotpStoreOutcome, WebAuthnChallenge,
};
pub use mtls::{
    CERT_THUMBPRINT_BYTES, CERT_THUMBPRINT_ENCODED_LEN, CertThumbprint, CertThumbprintError,
    CertThumbprintSetError, CertTrust, ClientCertThumbprintSet, ConfirmationClaim, GeneralPkiAttrs,
    MAX_CLIENT_CERT_THUMBPRINTS, MAX_MTLS_SUBJECT_BYTES, MAX_SPIFFE_ID_BYTES,
    MAX_SPIFFE_TRUST_DOMAIN_BYTES, MtlsSubjectError, PresentedClientCert, SpiffeId, SpiffeIdError,
    TlsClientAuthSubject, TlsClientAuthSubjectRef,
};
pub use outcome::{ErrorCode, Outcome, ProtocolError};
pub use par::{
    DPOP_JKT_FIELD, PAR_HANDLE_BYTES, PAR_REQUEST_URI_PREFIX, ParLookup, ParOutcome, ParRequestUri,
    ParRequestUriError, ParResponse, PushedAuthorization, REQUEST_OBJECT_FIELD, REQUEST_URI_FIELD,
    push as push_authorization_request,
};
pub use policy::{
    DEFAULT_DPOP_NONCE_LIFETIME_SECONDS, DEFAULT_LOCKOUT_DURATION_SECONDS,
    DEFAULT_LOCKOUT_MAX_ATTEMPTS, DEFAULT_LOCKOUT_WINDOW_SECONDS,
    DEFAULT_PAR_REQUEST_LIFETIME_SECONDS, DpopNonceLifetimeError, LockoutPolicy,
    LockoutPolicyError, MAX_DPOP_NONCE_LIFETIME_SECONDS, MAX_LOCKOUT_MAX_ATTEMPTS,
    MAX_LOCKOUT_SECONDS, MAX_PAR_REQUEST_LIFETIME_SECONDS, MIN_DPOP_NONCE_LIFETIME_SECONDS,
    MIN_PAR_REQUEST_LIFETIME_SECONDS, ParLifetimeError, Policy, PolicyLifetimes,
};
pub use port::{
    AdmissionRequest, AttemptLimiter, Attempts, AuditSink, ChallengeStore, CimdRejectionReason,
    ClientAdmin, ClientLookup, ClientMetadataResolution, ClientMetadataResolver, ClientPutOutcome,
    Creation, CredentialCheck, CredentialStore, DEFAULT_LIST_LIMIT, Deletion, ExternalKeyDirectory,
    Grants, JwksUpdateOutcome, KeyDirectory, MAX_LIST_LIMIT, ParStore, ParkedSignInStatus,
    PasskeyStore, PortFuture, PrincipalAdmin, PrincipalLookup, PrincipalPutOutcome, QuotaLimiter,
    QuotaOutcome, RandomSource, Recognized, ReplayStore, Retrieved, Sessions, Signer,
    StatusUpdateOutcome, TotpStore, TrustedIssuerAdmin, TrustedIssuerPutOutcome, TrustedIssuers,
    Verdict,
};
pub use principal::{
    CredentialVerifier, EmailClaim, Principal, PrincipalId, PrincipalIdError, PrincipalName,
    PrincipalNameError, PrincipalProfile, ProfileError, VerifierError,
};
pub use redirect::{Redirect, RedirectError, RegisteredRedirects};
pub use revoke::{
    HINT_ACCESS_TOKEN, HINT_REFRESH_TOKEN, TOKEN_FIELD, TOKEN_TYPE_HINT_FIELD, revoke,
};
pub use scope::{DiscoveryScopes, DiscoveryScopesError, MAX_DISCOVERY_TOKENS, Scope, ScopeError};
pub use secret::Secret;
pub use session::{
    AuthContext, CODE_CHALLENGE_METHOD_S256, Challenge, ChallengeError, ClientState, CodeVerifier,
    CodeVerifierError, MaxAge, MaxAgeError, Nonce, NonceError, ParkedHandle, ParkedHandleError,
    ParkedRequest, ParkedStep, PromptError, PromptSet, Session, SessionId, StateError,
};
pub use signature::{SIGNATURE_LENGTH, Signature, SignatureError, SigningInput};
pub use signin::{
    ConsentView, HANDLE_FIELD, MAX_PASSWORD_BYTES, PASSWORD_FIELD, SigninOutcome, TOTP_FIELD,
    USERNAME_FIELD, submit,
};
pub use time::{Lifetime, Timestamp, from_numeric_date, to_numeric_date};
pub use token::{
    AccessToken, CLIENT_ID_FIELD, CODE_FIELD, CODE_VERIFIER_FIELD, GRANT_TYPE_FIELD, IdToken,
    REDIRECT_URI_FIELD, REFRESH_TOKEN_FIELD, RESOURCE_FIELD, SCOPE_FIELD, TOKEN_TYPE_BEARER,
    TOKEN_TYPE_DPOP, TOKEN_TYPE_NA, TokenOutcome, TokenResponse, TokenType, exchange,
};
pub use token_exchange::{
    ACTOR_TOKEN_FIELD, ACTOR_TOKEN_TYPE_FIELD, GRANT_TYPE_TOKEN_EXCHANGE,
    REQUESTED_TOKEN_TYPE_FIELD, SUBJECT_TOKEN_FIELD, SUBJECT_TOKEN_TYPE_FIELD,
    TOKEN_TYPE_ACCESS_TOKEN, TOKEN_TYPE_ID_JAG, TOKEN_TYPE_ID_TOKEN, TOKEN_TYPE_JWT,
    exchange_token,
};
pub use totp::{
    TotpEnrollBeginOutcome, TotpEnrollConfirmOutcome, TotpEnrollmentChallenge, begin_enrollment,
    confirm_enrollment,
};
pub use uri::{
    MAX_ORIGIN_BYTES, OriginError, ParsedUri, UriError, parse_absolute_uri, parse_canonical_origin,
};
pub use userinfo::{
    UserinfoChallengeScheme, UserinfoClaims, UserinfoCredentials, UserinfoError, UserinfoOutcome,
    userinfo,
};
pub use webauthn::{
    MAX_ALLOWED_ORIGINS, MAX_AUTHENTICATOR_DATA_BYTES, MAX_CLIENT_DATA_JSON_BYTES,
    MAX_CREDENTIAL_ID_BYTES, MAX_PASSKEY_LABEL_CHARS, MAX_RP_NAME_BYTES, PasskeyCredential,
    PasskeyCredentialId, SignCountOutcome, UserVerificationRequirement, VerifiedAssertion,
    VerifiedRegistration, WebAuthnAuthBeginOutcome, WebAuthnAuthFinishInput,
    WebAuthnAuthFinishOutcome, WebAuthnAuthOptions, WebAuthnError, WebAuthnPolicy,
    WebAuthnPolicyError, WebAuthnRegBeginOutcome, WebAuthnRegFinishInput, WebAuthnRegFinishOutcome,
    WebAuthnRegOptions, begin_authentication, begin_registration, finish_authentication,
    finish_registration, verify_authentication_response, verify_client_data,
    verify_registration_response,
};
pub use wire::{
    Form, MAX_FORM_BYTES, MAX_NAME_LENGTH, MAX_PAIRS, MAX_REPEATED_VALUES, MAX_VALUE_LENGTH,
    WireError,
};
