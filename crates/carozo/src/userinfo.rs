//! The OpenID Connect UserInfo endpoint use case (OpenID Connect Core 1.0
//! section 5.3 and section 5.4).
//!
//! Validates a presented bearer access token through [`VerifiedAccessToken`],
//! confirms that its owning grant remains active in [`crate::Grants`], checks
//! that the token carries the `openid` scope, resolves the subject in
//! [`crate::PrincipalLookup`], and returns only the claims authorized by
//! the token's scope set (`openid`, `profile`, and `email`).
//!
//! # Security invariant
//!
//! An ID token, expired access token, invalid signature, or revoked grant
//! returns [`UserinfoError::InvalidToken`]. An active access token without the
//! `openid` scope returns [`UserinfoError::InsufficientScope`]. Absent profile
//! attributes are omitted rather than serialized as empty strings or `null`
//! (OpenID Connect Core 1.0 section 5.3.2).

use serde::Serialize;

use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::caps::UserinfoCaps;
use crate::digest::TokenHash;
use crate::dpop::{
    DpopCheckOutcome, DpopEndpoint, DpopHttpMethod, DpopNonce, DpopVerificationContext,
    verify_and_consume_proof,
};
use crate::fault::Fault;
use crate::grant::{GrantKind, TokenKind, TokenLookup, TokenSubject};
use crate::issuer::Endpoint;
use crate::jwt::VerifiedAccessToken;
use crate::mtls::ConfirmationClaim;

/// Standard OpenID Connect claims returned by the UserInfo endpoint.
///
/// # Security invariant
///
/// Always includes `sub`, and includes `profile` (`name`, `preferred_username`)
/// and `email` (`email`, `email_verified`) claims only when both authorized by
/// the verified access token's scope set and present on the principal record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UserinfoClaims {
    /// Subject identifier (`sub`), always present.
    sub: String,
    /// Full display name (`name`), released under the `profile` scope when set.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// Shorthand username (`preferred_username`), released under `profile`.
    #[serde(skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
    /// Email address (`email`), released under the `email` scope when set.
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    /// Whether `email` is verified (`email_verified`), released with `email`.
    #[serde(skip_serializing_if = "Option::is_none")]
    email_verified: Option<bool>,
}

impl UserinfoClaims {
    /// Returns the subject identifier (`sub`).
    #[must_use]
    pub fn sub(&self) -> &str {
        &self.sub
    }

    /// Returns the `name` claim when released.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Returns the `preferred_username` claim when released.
    #[must_use]
    pub fn preferred_username(&self) -> Option<&str> {
        self.preferred_username.as_deref()
    }

    /// Returns the `email` claim when released.
    #[must_use]
    pub fn email(&self) -> Option<&str> {
        self.email.as_deref()
    }

    /// Returns the `email_verified` claim when released.
    #[must_use]
    pub const fn email_verified(&self) -> Option<bool> {
        self.email_verified
    }

    /// Serializes the claims object to JSON with absent members omitted.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("UserinfoClaims serializes to JSON")
    }
}

/// Closed RFC 6750 section 3.1 and RFC 9449 section 7.1 refusal codes for
/// UserInfo requests.
///
/// # Security invariant
///
/// Carries no free text or token bytes so HTTP error headers never echo
/// attacker-controlled input or reveal verification internals.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum UserinfoError {
    /// The request is malformed or presents the token in multiple places.
    InvalidRequest,
    /// The access token is invalid, expired, revoked, scheme-mismatched, or
    /// names no registered principal.
    InvalidToken,
    /// The access token is valid and active but lacks the `openid` scope.
    InsufficientScope,
    /// The presented DPoP proof failed RFC 9449 verification or replay checks.
    InvalidDpopProof,
}

impl UserinfoError {
    /// Returns the RFC 6750 or RFC 9449 error code wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            UserinfoError::InvalidRequest => "invalid_request",
            UserinfoError::InvalidToken => "invalid_token",
            UserinfoError::InsufficientScope => "insufficient_scope",
            UserinfoError::InvalidDpopProof => "invalid_dpop_proof",
        }
    }
}

/// Authentication credentials presented to `/oauth2/userinfo`.
///
/// # Security invariant
///
/// Separates unbound RFC 6750 `Bearer` credentials from sender-constrained
/// RFC 9449 `DPoP` credentials at the type level so a DPoP-bound token cannot
/// downgrade to Bearer and a Bearer-only token cannot skip scheme validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserinfoCredentials<'a> {
    /// Unbound `Authorization: Bearer <access_token>` (or form body token).
    Bearer(&'a str),
    /// Sender-constrained `Authorization: DPoP <access_token>` paired with a
    /// `DPoP` proof header and HTTP request method.
    Dpop {
        /// The compact `at+jwt` access token extracted from `Authorization: DPoP`.
        access_token: &'a str,
        /// The compact `dpop+jwt` proof extracted from the `DPoP` HTTP header.
        dpop_proof: &'a str,
        /// The HTTP method (`GET` or `POST`) used to invoke `/oauth2/userinfo`.
        method: DpopHttpMethod,
    },
}

/// HTTP `WWW-Authenticate` challenge scheme rendered for a denied UserInfo
/// request.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum UserinfoChallengeScheme {
    /// Render `WWW-Authenticate: Bearer ...`.
    Bearer,
    /// Render `WWW-Authenticate: DPoP ..., algs="ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87"`.
    Dpop,
}

/// Result of evaluating one `/oauth2/userinfo` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UserinfoOutcome {
    /// Claims authorized for the verified access token, paired with an
    /// optional proactive resource-server `DPoP-Nonce` when DPoP was used.
    Claims {
        /// The filtered OpenID Connect claims object.
        claims: UserinfoClaims,
        /// Fresh resource-server `DPoP-Nonce` header value when DPoP was used.
        dpop_nonce: Option<DpopNonce>,
    },
    /// A DPoP request requires a fresh resource-server `DPoP-Nonce` retry
    /// (`HTTP 401` with `WWW-Authenticate: DPoP error="use_dpop_nonce"` and
    /// `DPoP-Nonce` header).
    UseDpopNonce(DpopNonce),
    /// Token or DPoP refusal mapped to an RFC 6750 or RFC 9449 challenge.
    Denied {
        /// The closed refusal code.
        error: UserinfoError,
        /// The `WWW-Authenticate` scheme (`Bearer` or `DPoP`) to emit.
        scheme: UserinfoChallengeScheme,
    },
}

/// Resolves OpenID Connect UserInfo claims for presented `Bearer` or `DPoP`
/// access-token credentials.
///
/// # Security invariant
///
/// Verifies signature, `typ: "at+jwt"`, issuer, and expiry via
/// [`VerifiedAccessToken::verify`], confirms the grant is live via
/// [`crate::Grants::resolve`], enforces RFC 9449 section 7.2 downgrade refusal
/// between Bearer and DPoP schemes, verifies resource-server DPoP proofs with
/// [`crate::dpop::DpopNonceSurface::ResourceServer`] and single-use `jti` consumption,
/// enforces the `openid` scope, and filters returned claims strictly by the
/// verified token's scope set.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] when `key_directory`, `grants`,
/// `replay_store`, or `principal_lookup` cannot be reached, or
/// [`Fault::Invariant`] when timestamps overflow.
pub async fn userinfo(
    caps: &UserinfoCaps<'_>,
    credentials: UserinfoCredentials<'_>,
) -> Result<Decision<UserinfoOutcome>, Fault> {
    let mut audit = AuditTrail::empty();

    let (raw_token, default_scheme) = match credentials {
        UserinfoCredentials::Bearer(token) => (token, UserinfoChallengeScheme::Bearer),
        UserinfoCredentials::Dpop { access_token, .. } => {
            (access_token, UserinfoChallengeScheme::Dpop)
        }
    };

    let keys = caps
        .keys
        .keys()
        .await
        .map_err(|_| Fault::unavailable("key_directory"))?;

    let Ok(verified) = VerifiedAccessToken::verify(raw_token, caps.issuer, &keys, caps.now) else {
        audit.push(AuditEvent::userinfo_denied());
        return Ok(Decision::granted(
            UserinfoOutcome::Denied {
                error: UserinfoError::InvalidToken,
                scheme: default_scheme,
            },
            audit,
        ));
    };

    let lookup = caps
        .grants
        .resolve(TokenHash::from_token_id(verified.jti()))
        .await
        .map_err(|_| Fault::unavailable("grants"))?;
    let TokenLookup::Active(record) = lookup else {
        audit.push(AuditEvent::userinfo_denied());
        return Ok(Decision::granted(
            UserinfoOutcome::Denied {
                error: UserinfoError::InvalidToken,
                scheme: default_scheme,
            },
            audit,
        ));
    };
    let TokenSubject::Principal(record_principal) = record.subject() else {
        audit.push(AuditEvent::userinfo_denied());
        return Ok(Decision::granted(
            UserinfoOutcome::Denied {
                error: UserinfoError::InvalidToken,
                scheme: default_scheme,
            },
            audit,
        ));
    };
    if record.kind() != TokenKind::Access
        || record.grant_kind() != GrantKind::AuthorizationCode
        || !record.is_live_at(caps.now)
        || record.client() != verified.client_id()
        || record_principal.as_str() != verified.subject()
        || record.confirmation() != verified.confirmation()
    {
        audit.push(AuditEvent::userinfo_denied());
        return Ok(Decision::granted(
            UserinfoOutcome::Denied {
                error: UserinfoError::InvalidToken,
                scheme: default_scheme,
            },
            audit,
        ));
    }

    let (dpop_nonce, challenge_scheme) = match (credentials, verified.confirmation()) {
        // RFC 9449 section 7.2: a DPoP-bound token presented with Bearer is
        // rejected with a DPoP invalid_token challenge.
        (UserinfoCredentials::Bearer(_), Some(ConfirmationClaim::DpopJkt(_))) => {
            audit.push(AuditEvent::dpop_proof_rejected());
            audit.push(AuditEvent::userinfo_denied());
            return Ok(Decision::granted(
                UserinfoOutcome::Denied {
                    error: UserinfoError::InvalidToken,
                    scheme: UserinfoChallengeScheme::Dpop,
                },
                audit,
            ));
        }
        // RFC 8705 section 3: a certificate-bound access token requires a
        // presented, unexpired mutual TLS client certificate whose SHA-256
        // thumbprint matches `cnf.x5t#S256` in constant time.
        (UserinfoCredentials::Bearer(_), Some(ConfirmationClaim::CertThumbprint(expected))) => {
            let matched = caps.presented_cert.is_some_and(|cert| {
                !cert.is_expired_at(caps.now) && &cert.thumbprint() == expected
            });
            if !matched {
                audit.push(AuditEvent::mtls_client_auth_failed());
                audit.push(AuditEvent::userinfo_denied());
                return Ok(Decision::granted(
                    UserinfoOutcome::Denied {
                        error: UserinfoError::InvalidToken,
                        scheme: UserinfoChallengeScheme::Bearer,
                    },
                    audit,
                ));
            }
            (None, UserinfoChallengeScheme::Bearer)
        }
        // Unbound or certificate-bound token presented with DPoP scheme is
        // rejected.
        (UserinfoCredentials::Dpop { .. }, None | Some(ConfirmationClaim::CertThumbprint(_))) => {
            audit.push(AuditEvent::dpop_proof_rejected());
            audit.push(AuditEvent::userinfo_denied());
            return Ok(Decision::granted(
                UserinfoOutcome::Denied {
                    error: UserinfoError::InvalidToken,
                    scheme: UserinfoChallengeScheme::Dpop,
                },
                audit,
            ));
        }
        // Standard unbound Bearer token.
        (UserinfoCredentials::Bearer(_), None) => (None, UserinfoChallengeScheme::Bearer),
        // Sender-constrained DPoP token with matching DPoP proof.
        (
            UserinfoCredentials::Dpop {
                access_token,
                dpop_proof,
                method,
            },
            Some(ConfirmationClaim::DpopJkt(expected_jkt)),
        ) => {
            let dpop_ctx = DpopVerificationContext::from_policy(
                caps.issuer,
                caps.policy,
                caps.dpop_nonce_key,
                caps.now,
            );
            match verify_and_consume_proof(
                dpop_proof,
                method,
                caps.effective_dpop_origin(),
                DpopEndpoint::ResourceServer {
                    endpoint: Endpoint::Userinfo,
                    access_token,
                    expected_jkt,
                },
                &dpop_ctx,
                caps.replay,
                &mut audit,
            )
            .await?
            {
                DpopCheckOutcome::Accepted { fresh_nonce, .. } => {
                    (Some(fresh_nonce), UserinfoChallengeScheme::Dpop)
                }
                DpopCheckOutcome::UseDpopNonce(fresh_rs_nonce) => {
                    return Ok(Decision::granted(
                        UserinfoOutcome::UseDpopNonce(fresh_rs_nonce),
                        audit,
                    ));
                }
                DpopCheckOutcome::InvalidProof => {
                    audit.push(AuditEvent::userinfo_denied());
                    return Ok(Decision::granted(
                        UserinfoOutcome::Denied {
                            error: UserinfoError::InvalidDpopProof,
                            scheme: UserinfoChallengeScheme::Dpop,
                        },
                        audit,
                    ));
                }
            }
        }
    };

    if !verified.scope().contains("openid") {
        audit.push(AuditEvent::userinfo_denied());
        return Ok(Decision::granted(
            UserinfoOutcome::Denied {
                error: UserinfoError::InsufficientScope,
                scheme: challenge_scheme,
            },
            audit,
        ));
    }

    let Some(principal) = caps
        .principals
        .find(record_principal.clone())
        .await
        .map_err(|_| Fault::unavailable("principal_lookup"))?
    else {
        audit.push(AuditEvent::userinfo_denied());
        return Ok(Decision::granted(
            UserinfoOutcome::Denied {
                error: UserinfoError::InvalidToken,
                scheme: challenge_scheme,
            },
            audit,
        ));
    };

    let scope = verified.scope();
    let (name, preferred_username) = if scope.contains("profile") {
        (
            principal.profile().display_name().map(str::to_owned),
            Some(principal.name().as_str().to_owned()),
        )
    } else {
        (None, None)
    };
    let (email, email_verified) = if scope.contains("email") {
        match principal.profile().email() {
            Some(address) => (
                Some(address.to_owned()),
                Some(principal.profile().email_verified()),
            ),
            None => (None, None),
        }
    } else {
        (None, None)
    };

    let claims = UserinfoClaims {
        sub: principal.id().as_str().to_owned(),
        name,
        preferred_username,
        email,
        email_verified,
    };

    audit.push(AuditEvent::userinfo_served(
        principal.id(),
        verified.client_id(),
    ));
    Ok(Decision::granted(
        UserinfoOutcome::Claims { claims, dpop_nonce },
        audit,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audience::Audience;
    use crate::caps::{CoreTokenCaps, FederationCaps, TokenCaps};
    use crate::client::{Client, ClientId, ClientSpec, ClientType};
    use crate::digest::CodeHash;
    use crate::dpop::DpopNonceKey;
    use crate::entropy::{AuthorizationCode, Entropy, IDENTIFIER_LENGTH};
    use crate::grant::{CodeBinding, Consent, Grant, GrantId};
    use crate::issuer::Issuer;
    use crate::key::{ActiveSigningKey, Algorithm, KeyId, PublicKey, PublicKeySet};
    use crate::port::{Creation, Grants as _, PortFuture, PrincipalLookup, Signer};
    use crate::principal::{Principal, PrincipalId, PrincipalName, PrincipalProfile};
    use crate::redirect::RegisteredRedirects;
    use crate::scope::Scope;
    use crate::session::Challenge;
    use crate::signature::{Signature, SigningInput};
    use crate::test_support::{
        FixtureClients, FixtureExternalKeys, FixtureGrants, FixtureKeys, FixtureQuotaLimiter,
        FixtureTrustedIssuers, SequenceSource, block_on, default_policy,
    };
    use crate::time::{Lifetime, Timestamp};
    use crate::token::{self, TokenOutcome};

    const NOW: i64 = 1_700_000_000_000;
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    struct TestSigner(carozo_crypto::Es256SigningKey);

    impl Signer for TestSigner {
        fn sign(&self, _key: KeyId, input: SigningInput) -> PortFuture<'_, Signature> {
            let sig = self.0.sign(input.as_bytes());
            Box::pin(async move { Ok(Signature::from_bytes(sig)) })
        }
    }

    struct OnePrincipal(Principal);

    impl PrincipalLookup for OnePrincipal {
        fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
            let found = (self.0.name() == &name).then(|| self.0.clone());
            Box::pin(async move { Ok(found) })
        }

        fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
            let found = (self.0.id() == &id).then(|| self.0.clone());
            Box::pin(async move { Ok(found) })
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn issue(
        issuer: &Issuer,
        key: &ActiveSigningKey,
        clients: &FixtureClients,
        grants: &FixtureGrants,
        signer: &TestSigner,
        source: &SequenceSource,
        scope: &str,
        id_byte: u8,
    ) -> (GrantId, token::TokenResponse) {
        let entropy = Entropy::new(source);
        let code: AuthorizationCode = entropy.authorization_code().unwrap();
        let grant_id = GrantId::new([id_byte; IDENTIFIER_LENGTH]);
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let grant = Grant::new(
            grant_id,
            Consent::new(
                crate::client::ClientIdentifier::parse_protocol("oidc-app").unwrap(),
                PrincipalId::parse("demo").unwrap(),
                crate::authorization_details::GrantedPermissions::from_scope(
                    Scope::parse(scope).unwrap(),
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
        let nonce_key = DpopNonceKey::from_bytes([0x55_u8; 32]);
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
            key,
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
            "grant_type=authorization_code&code={}&client_id=oidc-app\
             &redirect_uri=https://client.example/cb&code_verifier={VERIFIER}",
            code.encode().as_str()
        );
        let resp = block_on(token::exchange(&caps, None, None, &body))
            .unwrap()
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .unwrap();
        (grant_id, resp)
    }

    #[test]
    fn userinfo_filters_claims_by_scope_and_enforces_revocation_and_openid_scope() {
        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let key_id = KeyId::parse("k1").unwrap();
        let active = ActiveSigningKey::new(key_id.clone(), Algorithm::Es256);
        let signing = carozo_crypto::Es256SigningKey::from_scalar([41u8; 32]).unwrap();
        let (x, y) = signing.public_key().coordinates();
        let keys = FixtureKeys::published(PublicKeySet::single(
            PublicKey::es256(key_id, x, y).unwrap(),
        ));
        let signer = TestSigner(signing);
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let client = Client::new(
            ClientId::parse("oidc-app").unwrap(),
            redirects,
            Scope::parse("openid profile email example:read").unwrap(),
            Audience::parse(&["https://api.example.test"]).unwrap(),
        );
        let clients = FixtureClients::new(vec![client]);
        let grants = FixtureGrants::new();
        let source = SequenceSource::default();
        let profile =
            PrincipalProfile::new(Some("Demo Person"), Some("demo@example.test"), true).unwrap();
        let principals = OnePrincipal(
            Principal::new(
                PrincipalId::parse("demo").unwrap(),
                PrincipalName::parse("demo").unwrap(),
            )
            .with_profile(profile),
        );

        let policy = default_policy();
        let nonce_key = DpopNonceKey::from_bytes([0x55_u8; 32]);
        let caps = UserinfoCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &issuer,
            grants: &grants,
            replay: &grants,
            principals: &principals,
            keys: &keys,
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };

        // 1. openid only -> only `sub` is emitted.
        let (_, openid_only) = issue(
            &issuer, &active, &clients, &grants, &signer, &source, "openid", 1,
        );
        let decision = block_on(userinfo(
            &caps,
            UserinfoCredentials::Bearer(openid_only.access_token().as_str()),
        ))
        .unwrap();
        let UserinfoOutcome::Claims { claims, dpop_nonce } = decision.outcome.granted().unwrap()
        else {
            panic!("expected claims");
        };
        assert!(dpop_nonce.is_none());
        assert_eq!(claims.to_json(), r#"{"sub":"demo"}"#);

        // 2. openid profile email -> full standard claims released.
        let (full_grant, full_tokens) = issue(
            &issuer,
            &active,
            &clients,
            &grants,
            &signer,
            &source,
            "openid profile email",
            2,
        );
        let decision = block_on(userinfo(
            &caps,
            UserinfoCredentials::Bearer(full_tokens.access_token().as_str()),
        ))
        .unwrap();
        let UserinfoOutcome::Claims { claims, .. } = decision.outcome.granted().unwrap() else {
            panic!("expected claims");
        };
        assert_eq!(claims.sub(), "demo");
        assert_eq!(claims.name(), Some("Demo Person"));
        assert_eq!(claims.preferred_username(), Some("demo"));
        assert_eq!(claims.email(), Some("demo@example.test"));
        assert_eq!(claims.email_verified(), Some(true));

        // 3. Presenting the ID token instead of the access token -> InvalidToken.
        let id_tok = full_tokens.id_token().expect("id_token emitted");
        let decision = block_on(userinfo(
            &caps,
            UserinfoCredentials::Bearer(id_tok.as_str()),
        ))
        .unwrap();
        assert_eq!(
            decision.outcome.granted(),
            Some(UserinfoOutcome::Denied {
                error: UserinfoError::InvalidToken,
                scheme: UserinfoChallengeScheme::Bearer,
            })
        );

        // 4. Revoking the grant immediately invalidates the access token at UserInfo.
        block_on(grants.revoke(full_grant)).unwrap();
        let decision = block_on(userinfo(
            &caps,
            UserinfoCredentials::Bearer(full_tokens.access_token().as_str()),
        ))
        .unwrap();
        assert_eq!(
            decision.outcome.granted(),
            Some(UserinfoOutcome::Denied {
                error: UserinfoError::InvalidToken,
                scheme: UserinfoChallengeScheme::Bearer,
            })
        );

        // 5. Access token without `openid` scope -> InsufficientScope (403).
        let (_, no_openid) = issue(
            &issuer,
            &active,
            &clients,
            &grants,
            &signer,
            &source,
            "example:read",
            3,
        );
        let decision = block_on(userinfo(
            &caps,
            UserinfoCredentials::Bearer(no_openid.access_token().as_str()),
        ))
        .unwrap();
        assert_eq!(
            decision.outcome.granted(),
            Some(UserinfoOutcome::Denied {
                error: UserinfoError::InsufficientScope,
                scheme: UserinfoChallengeScheme::Bearer,
            })
        );

        // 6. Access token minted via `client_credentials` -> InvalidToken (even if a
        //    principal with the same subject exists).
        let svc_id = ClientId::parse("demo").unwrap();
        let svc_client = Client::build(ClientSpec::service(
            svc_id,
            Scope::parse("example:read").unwrap(),
            Audience::parse(&["https://api.example.test"]).unwrap(),
            crate::client::ClientAuth::SecretBasic(
                crate::client::ClientSecretHash::from_secret_bytes(b"svc-secret"),
            ),
        ))
        .unwrap();
        let svc_clients = FixtureClients::new(vec![svc_client]);
        let cc_policy = default_policy();
        let quota = FixtureQuotaLimiter::new();
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let cc_caps = CoreTokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &cc_policy,
            issuer: &issuer,
            clients: &svc_clients,
            client_metadata: &client_metadata,
            grants: &grants,
            replay: &grants,
            signer: &signer,
            key: &active,
            quota: &quota,
            entropy: Entropy::new(&source),
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };
        let basic = {
            use base64::Engine as _;
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("demo:svc-secret")
            )
        };
        let svc_tokens = block_on(crate::client_credentials::issue_client_credentials(
            &cc_caps,
            Some(&basic),
            None,
            "grant_type=client_credentials",
        ))
        .unwrap()
        .outcome
        .granted()
        .and_then(TokenOutcome::into_issued)
        .unwrap();
        let decision = block_on(userinfo(
            &caps,
            UserinfoCredentials::Bearer(svc_tokens.access_token().as_str()),
        ))
        .unwrap();
        assert_eq!(
            decision.outcome.granted(),
            Some(UserinfoOutcome::Denied {
                error: UserinfoError::InvalidToken,
                scheme: UserinfoChallengeScheme::Bearer,
            })
        );
    }

    #[test]
    fn userinfo_verifies_dpop_proof_against_trailing_slash_issuer() {
        let issuer = Issuer::parse("https://issuer.example/").expect("trailing-slash issuer");
        let key_id = KeyId::parse("k1").unwrap();
        let active = ActiveSigningKey::new(key_id.clone(), Algorithm::Es256);
        let signing = carozo_crypto::Es256SigningKey::from_scalar([41u8; 32]).unwrap();
        let (x, y) = signing.public_key().coordinates();
        let keys = FixtureKeys::published(PublicKeySet::single(
            PublicKey::es256(key_id, x, y).unwrap(),
        ));
        let signer = TestSigner(signing);
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let client = Client::new(
            ClientId::parse("oidc-app").unwrap(),
            redirects.clone(),
            Scope::parse("openid").unwrap(),
            Audience::parse(&["https://api.example.test"]).unwrap(),
        );
        let clients = FixtureClients::new(vec![client]);
        let grants = FixtureGrants::new();
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let code: AuthorizationCode = entropy.authorization_code().unwrap();
        let grant_id = GrantId::new([9u8; IDENTIFIER_LENGTH]);
        let grant = Grant::new(
            grant_id,
            Consent::new(
                crate::client::ClientIdentifier::parse_protocol("oidc-app").unwrap(),
                PrincipalId::parse("demo").unwrap(),
                crate::authorization_details::GrantedPermissions::from_scope(
                    Scope::parse("openid").unwrap(),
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
            Timestamp::from_millis(NOW + 600_000),
        );
        assert_eq!(block_on(grants.create(grant)).unwrap(), Creation::Created);

        let policy = default_policy().with_dpop_require_nonce(false);
        let nonce_key = DpopNonceKey::from_bytes([0x55_u8; 32]);
        let dpop_key = carozo_crypto::Es256SigningKey::from_scalar([0x77_u8; 32]).unwrap();
        let token_proof = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "jti-ui-tok-1",
            None,
            None,
        );
        let trusted_issuers = FixtureTrustedIssuers::empty();
        let external_keys = FixtureExternalKeys::empty();
        let quota = FixtureQuotaLimiter::new();
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let token_caps = TokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            grants: &grants,
            replay: &grants,
            signer: &signer,
            key: &active,
            federation: FederationCaps {
                keys: &keys,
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
            "grant_type=authorization_code&code={}&client_id=oidc-app\
             &redirect_uri=https://client.example/cb&code_verifier={VERIFIER}",
            code.encode().as_str()
        );
        let token_resp = block_on(token::exchange(
            &token_caps,
            None,
            Some(&token_proof),
            &body,
        ))
        .unwrap()
        .outcome
        .granted()
        .and_then(TokenOutcome::into_issued)
        .expect("DPoP token issued for trailing-slash issuer");
        assert_eq!(token_resp.token_type(), "DPoP");

        let principals = OnePrincipal(Principal::new(
            PrincipalId::parse("demo").unwrap(),
            PrincipalName::parse("demo").unwrap(),
        ));
        let ui_caps = UserinfoCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &issuer,
            grants: &grants,
            replay: &grants,
            principals: &principals,
            keys: &keys,
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };
        let ath = crate::dpop::compute_ath(token_resp.access_token().as_str());
        let ui_proof = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "GET",
            "https://issuer.example/oauth2/userinfo",
            NOW / 1_000,
            "jti-ui-get-1",
            None,
            Some(&ath),
        );
        let decision = block_on(userinfo(
            &ui_caps,
            UserinfoCredentials::Dpop {
                access_token: token_resp.access_token().as_str(),
                dpop_proof: &ui_proof,
                method: DpopHttpMethod::Get,
            },
        ))
        .unwrap();
        let UserinfoOutcome::Claims { claims, dpop_nonce } = decision
            .outcome
            .granted()
            .expect("trailing-slash issuer accepts canonical /oauth2/userinfo htu")
        else {
            panic!("expected claims");
        };
        assert_eq!(claims.sub(), "demo");
        assert!(dpop_nonce.is_some());
    }
}
