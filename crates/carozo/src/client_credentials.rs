//! OAuth 2.1 `client_credentials` token issuance (RFC 6749 section 4.4).
//!
//! Confidential service accounts authenticate with `private_key_jwt` (or HTTP
//! Basic) and receive short-lived RFC 9068 `at+jwt` access tokens bound to the
//! client's registered audience and scope set.
//!
//! # Security invariant
//!
//! Only authenticated confidential clients whose [`crate::AllowedGrants`]
//! authorizes `client_credentials` can receive tokens. Every issued token
//! persists a `client_credentials` grant record in [`crate::Grants`] so
//! revocation and introspection work identically to interactive grants while
//! `/oauth2/userinfo` refuses service-account tokens. Refresh tokens, ID
//! tokens, and the `openid` scope are never granted.

use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::authorization_details::GrantedPermissions;
use crate::caps::CoreTokenCaps;
use crate::client::Client;
use crate::client_auth::{self, ClientAuthOutcome, ClientAuthPolicy};
use crate::fault::Fault;
use crate::grant::{NonInteractiveGrantKind, TokenSubject};
use crate::outcome::{ErrorCode, ProtocolError};
use crate::scope::Scope;
use crate::token::{
    GRANT_TYPE_FIELD, NonInteractiveIssuance, RESOURCE_FIELD, SCOPE_FIELD, SenderBindingOutcome,
    TokenOutcome, check_client_quota, issue_non_interactive_token, parse_requested_resources,
    resolve_sender_binding,
};
use crate::wire::{Form, WireError};

/// The grant type for confidential service-account token issuance (RFC 6749
/// section 4.4).
pub const GRANT_TYPE_CLIENT_CREDENTIALS: &str = "client_credentials";

/// The denial returned when the request body is malformed or missing
/// `grant_type`.
const INVALID_REQUEST: ProtocolError = ProtocolError::new(ErrorCode::InvalidRequest);

/// The denial returned when the client is not confidential or fails
/// authentication.
const INVALID_CLIENT: ProtocolError = ProtocolError::new(ErrorCode::InvalidClient);

/// The denial returned when the authenticated client is not permitted to use
/// `client_credentials`.
const UNAUTHORIZED_CLIENT: ProtocolError = ProtocolError::new(ErrorCode::UnauthorizedClient);

/// The denial returned when another grant type is submitted to
/// [`issue_client_credentials`].
const UNSUPPORTED_GRANT_TYPE: ProtocolError = ProtocolError::new(ErrorCode::UnsupportedGrantType);

/// The denial returned when the requested scope is malformed, exceeds the
/// client's registered scopes, or contains `openid`.
const INVALID_SCOPE: ProtocolError = ProtocolError::new(ErrorCode::InvalidScope);

/// The denial returned when an RFC 8707 `resource` indicator is malformed or
/// not registered for the client.
const INVALID_TARGET: ProtocolError = ProtocolError::new(ErrorCode::InvalidTarget);

/// Issues one RFC 9068 `at+jwt` access token for a confidential client using
/// `grant_type=client_credentials` with optional RFC 9449 DPoP sender binding.
///
/// # Security invariant
///
/// Requires confidential client authentication, verifies that
/// [`crate::AllowedGrants::has_client_credentials`] is true, forbids the
/// `openid` scope, signs the access token before committing the grant and
/// access-token digest atomically, and never issues a refresh token or
/// identifier token. When a `DPoP` proof header is present or required by the
/// client registration, verifies `POST <issuer>/oauth2/token`, consumes
/// `(jkt, jti)` replay state, binds `cnf.jkt` in the signed JWT and persisted
/// grant record, and returns `token_type = "DPoP"` with a proactive
/// `DPoP-Nonce` or [`TokenOutcome::UseDpopNonce`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with `client_lookup`, `grants`,
/// `replay_store`, `entropy`, or `signer` when the corresponding capability
/// cannot be reached, and [`Fault::Invariant`] if lifetimes or freshly minted
/// digests violate domain bounds.
pub async fn issue_client_credentials(
    caps: &CoreTokenCaps<'_>,
    auth_header: Option<&str>,
    dpop_header: Option<&str>,
    body: &str,
) -> Result<Decision<TokenOutcome>, Fault> {
    let form = match Form::parse_with_multi(body, &[RESOURCE_FIELD]) {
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
    if grant_type != GRANT_TYPE_CLIENT_CREDENTIALS {
        return Ok(Decision::denied(UNSUPPORTED_GRANT_TYPE, audit));
    }

    let auth_caps = caps.client_auth_caps();
    let client = match client_auth::authenticate(
        &auth_caps,
        auth_header,
        &form,
        ClientAuthPolicy::ConfidentialOnly,
        &mut audit,
    )
    .await?
    {
        ClientAuthOutcome::Authenticated(client) => client,
        ClientAuthOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
    };

    issue_for_authenticated(caps, &client, &form, dpop_header, audit).await
}

/// Issues a `client_credentials` access token for an already-authenticated
/// confidential client.
pub(crate) async fn issue_for_authenticated(
    caps: &CoreTokenCaps<'_>,
    client: &Client,
    form: &Form<'_>,
    dpop_header: Option<&str>,
    mut audit: AuditTrail,
) -> Result<Decision<TokenOutcome>, Fault> {
    if !client.auth().is_confidential() {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(Decision::denied(INVALID_CLIENT, audit));
    }
    if !client.allowed_grants().has_client_credentials() {
        return Ok(Decision::denied(UNAUTHORIZED_CLIENT, audit));
    }
    if let Some(retry_after) = check_client_quota(caps, client, &mut audit).await? {
        return Ok(Decision::granted(
            TokenOutcome::RateLimited { retry_after },
            audit,
        ));
    }

    let effective_scope = match form.value(SCOPE_FIELD) {
        None => {
            if client.scopes().contains("openid") {
                audit.push(AuditEvent::scope_refused(client));
                return Ok(Decision::denied(INVALID_SCOPE, audit));
            }
            client.scopes().clone()
        }
        Some(raw_scope) => {
            let Ok(requested) = Scope::parse(raw_scope) else {
                audit.push(AuditEvent::scope_refused(client));
                return Ok(Decision::denied(INVALID_SCOPE, audit));
            };
            if requested.contains("openid") || !requested.is_subset_of(client.scopes()) {
                audit.push(AuditEvent::scope_refused(client));
                return Ok(Decision::denied(INVALID_SCOPE, audit));
            }
            requested
        }
    };

    let Ok(permissions) = GrantedPermissions::from_scope(effective_scope) else {
        audit.push(AuditEvent::scope_refused(client));
        return Ok(Decision::denied(INVALID_SCOPE, audit));
    };

    let requested_audience = match parse_requested_resources(form, client.audience()) {
        Ok(audience) => audience,
        Err(error) => return Ok(Decision::denied(error, audit)),
    };
    let effective_audience = requested_audience.unwrap_or_else(|| client.audience().clone());

    let (confirmation, dpop_nonce) =
        match resolve_sender_binding(caps, client, dpop_header, &mut audit).await? {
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

    let lifetime = caps.policy.access_token_lifetime_for(client);
    let expires_at = caps.now.checked_add(lifetime).ok_or(Fault::invariant(
        "the access token expiry leaves the representable range",
    ))?;

    let Some(registered_client_id) = client.registered_id() else {
        return Ok(Decision::denied(UNAUTHORIZED_CLIENT, audit));
    };
    issue_non_interactive_token(
        caps,
        NonInteractiveIssuance {
            client,
            subject: TokenSubject::Client(registered_client_id.clone()),
            grant_kind: NonInteractiveGrantKind::ClientCredentials,
            permissions,
            audience: effective_audience,
            lifetime,
            expires_at,
            confirmation,
            dpop_nonce,
            actor_chain: None,
            issued_token_type: None,
        },
        audit,
        |grant_id| AuditEvent::client_credentials_issued(grant_id, client.id()),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audience::Audience;
    use crate::client::{
        AllowedGrants, ClientAuth, ClientId, ClientSecretHash, ClientSpec, ClientType,
    };
    use crate::client_auth::CLIENT_ASSERTION_TYPE_JWT_BEARER;
    use crate::digest::TokenHash;
    use crate::dpop::DpopNonceKey;
    use crate::entropy::Entropy;
    use crate::grant::{GrantKind, TokenKind, TokenLookup};
    use crate::issuer::Issuer;
    use crate::jwt;
    use crate::key::{
        ActiveSigningKey, Algorithm, ClientPublicKeySet, KeyId, PublicKey, PublicKeySet,
    };
    use crate::port::{Grants as _, PortFuture, Signer};
    use crate::redirect::RegisteredRedirects;
    use crate::signature::{Signature, SigningInput};
    use crate::test_support::{
        FixtureClients, FixtureGrants, FixtureQuotaLimiter, SequenceSource, block_on,
        default_policy,
    };
    use crate::time::Timestamp;
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    const NOW: i64 = 1_700_000_000_000;

    struct Es256Signer(carozo_crypto::Es256SigningKey);

    impl Signer for Es256Signer {
        fn sign(&self, _key: KeyId, input: SigningInput) -> PortFuture<'_, Signature> {
            let sig = self.0.sign(input.as_bytes());
            Box::pin(async move { Ok(Signature::from_bytes(sig)) })
        }
    }

    fn sign_client_assertion(
        key: &carozo_crypto::Es256SigningKey,
        kid: &str,
        client_id: &str,
        issuer: &str,
        jti: &str,
    ) -> String {
        let header =
            format!(r#"{{"alg":"ES256","typ":"client-authentication+jwt","kid":"{kid}"}}"#);
        let payload = format!(
            r#"{{"iss":"{client_id}","sub":"{client_id}","aud":"{issuer}","jti":"{jti}","exp":1700000120}}"#
        );
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(payload.as_bytes())
        );
        let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
        format!("{input}.{sig}")
    }

    #[test]
    fn private_key_jwt_service_account_issues_verifiable_access_token_without_refresh_or_id_token()
    {
        let server_key = carozo_crypto::Es256SigningKey::from_scalar([31u8; 32]).unwrap();
        let (sx, sy) = server_key.public_key().coordinates();
        let server_kid = KeyId::parse("srv-2026").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let client_key = carozo_crypto::Es256SigningKey::from_scalar([32u8; 32]).unwrap();
        let (cx, cy) = client_key.public_key().coordinates();
        let client_jwks = ClientPublicKeySet::new(vec![
            PublicKey::es256(KeyId::parse("svc-k1").unwrap(), cx, cy).unwrap(),
        ])
        .unwrap();

        let service = Client::build(ClientSpec::service(
            ClientId::parse("billing-svc").unwrap(),
            Scope::parse("billing:read billing:write").unwrap(),
            Audience::parse(&["https://billing.example.test"]).unwrap(),
            ClientAuth::PrivateKeyJwt(client_jwks),
        ))
        .unwrap();
        let mut web_spec = ClientSpec::interactive(
            ClientId::parse("web-conf").unwrap(),
            RegisteredRedirects::new(ClientType::Web, &["https://web.example/cb"]).unwrap(),
            Scope::parse("openid billing:read").unwrap(),
            Audience::parse(&["https://billing.example.test"]).unwrap(),
        );
        web_spec.auth = ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"web-secret"));
        let interactive_conf = Client::build(web_spec).unwrap();

        let mut dual_spec = ClientSpec::interactive(
            ClientId::parse("dual-svc").unwrap(),
            RegisteredRedirects::new(ClientType::Web, &["https://dual.example/cb"]).unwrap(),
            Scope::parse("openid billing:read").unwrap(),
            Audience::parse(&["https://billing.example.test"]).unwrap(),
        );
        dual_spec.auth =
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"dual-secret"));
        dual_spec.allowed_grants =
            AllowedGrants::parse_slice(&["authorization_code", "client_credentials"]).unwrap();
        let dual_grant = Client::build(dual_spec).unwrap();

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy();
        let clients = FixtureClients::new(vec![service.clone(), interactive_conf, dual_grant]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_key);
        let active_key = ActiveSigningKey::new(server_kid, Algorithm::Es256);
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
        let quota = FixtureQuotaLimiter::new();
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = CoreTokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            grants: &grants,
            replay: &grants,
            signer: &signer,
            key: &active_key,
            quota: &quota,
            entropy,
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };

        // Valid narrowed scope request via private_key_jwt.
        let assertion = sign_client_assertion(
            &client_key,
            "svc-k1",
            "billing-svc",
            "https://issuer.example",
            "jti-cc-1",
        );
        let body = format!(
            "grant_type=client_credentials&scope=billing:read&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={assertion}"
        );
        let decision = block_on(issue_client_credentials(&caps, None, None, &body)).unwrap();
        let response = decision
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .expect("token granted");
        assert!(response.refresh_token().is_none());
        assert!(response.id_token().is_none());
        assert_eq!(response.scope().unwrap().to_string(), "billing:read");

        let verified = jwt::VerifiedAccessToken::verify(
            response.access_token().as_str(),
            &issuer,
            &server_jwks,
            Timestamp::from_millis(NOW + 1_000),
        )
        .expect("verifiable at+jwt");
        assert_eq!(verified.subject(), "billing-svc");
        assert_eq!(verified.client_id().as_str(), "billing-svc");
        assert_eq!(verified.scope().to_string(), "billing:read");

        // Grant store records GrantKind::ClientCredentials and TokenSubject::Client.
        let lookup = block_on(grants.resolve(TokenHash::from_token_id(verified.jti()))).unwrap();
        match lookup {
            TokenLookup::Active(record) => {
                assert_eq!(record.kind(), TokenKind::Access);
                assert_eq!(record.grant_kind(), GrantKind::ClientCredentials);
                assert_eq!(
                    record.subject(),
                    &TokenSubject::Client(ClientId::parse("billing-svc").unwrap())
                );
            }
            other => panic!("expected active token record, got {other:?}"),
        }

        // Interactive confidential client without client_credentials grant gets unauthorized_client.
        let web_basic = format!("Basic {}", STANDARD.encode("web-conf:web-secret"));
        let denied = block_on(issue_client_credentials(
            &caps,
            Some(&web_basic),
            None,
            "grant_type=client_credentials",
        ))
        .unwrap();
        assert_eq!(denied.outcome.denial(), Some(UNAUTHORIZED_CLIENT));

        // Requesting openid scope on client_credentials is refused with invalid_scope.
        let dual_basic = format!("Basic {}", STANDARD.encode("dual-svc:dual-secret"));
        let openid_denied = block_on(issue_client_credentials(
            &caps,
            Some(&dual_basic),
            None,
            "grant_type=client_credentials&scope=openid",
        ))
        .unwrap();
        assert_eq!(openid_denied.outcome.denial(), Some(INVALID_SCOPE));

        // Omitting scope when registered scopes include openid is refused with invalid_scope.
        let implicit_openid = block_on(issue_client_credentials(
            &caps,
            Some(&dual_basic),
            None,
            "grant_type=client_credentials",
        ))
        .unwrap();
        assert_eq!(implicit_openid.outcome.denial(), Some(INVALID_SCOPE));

        // Explicit non-openid scope on dual-grant client succeeds.
        let dual_ok = block_on(issue_client_credentials(
            &caps,
            Some(&dual_basic),
            None,
            "grant_type=client_credentials&scope=billing:read",
        ))
        .unwrap();
        assert!(dual_ok.outcome.is_granted());
    }

    #[test]
    fn client_credentials_verifies_dpop_against_trailing_slash_issuer() {
        let server_key = carozo_crypto::Es256SigningKey::from_scalar([33u8; 32]).unwrap();
        let server_kid = KeyId::parse("srv-2026").unwrap();
        let mut spec = ClientSpec::service(
            ClientId::parse("billing-svc").unwrap(),
            Scope::parse("billing:read").unwrap(),
            Audience::parse(&["https://billing.example.test"]).unwrap(),
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"svc-secret")),
        );
        spec.token_binding = crate::client::TokenBindingPolicy::Dpop;
        let service = Client::build(spec).unwrap();

        let issuer = Issuer::parse("https://issuer.example/").expect("trailing-slash issuer");
        let policy = default_policy().with_dpop_require_nonce(false);
        let clients = FixtureClients::new(vec![service]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_key);
        let active_key = ActiveSigningKey::new(server_kid, Algorithm::Es256);
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
        let quota = FixtureQuotaLimiter::new();
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = CoreTokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            grants: &grants,
            replay: &grants,
            signer: &signer,
            key: &active_key,
            quota: &quota,
            entropy,
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };
        let basic = format!("Basic {}", STANDARD.encode("billing-svc:svc-secret"));
        let dpop_key = carozo_crypto::Es256SigningKey::from_scalar([0x66_u8; 32]).unwrap();
        let proof = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "jti-cc-dpop-1",
            None,
            None,
        );

        let decision = block_on(issue_client_credentials(
            &caps,
            Some(&basic),
            Some(&proof),
            "grant_type=client_credentials&scope=billing:read",
        ))
        .expect("no fault");
        let response = decision
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .expect("trailing-slash issuer accepts canonical /oauth2/token htu");
        assert_eq!(response.token_type(), "DPoP");
        assert!(response.dpop_nonce().is_some());
    }

    #[test]
    fn signer_outage_does_not_persist_client_credentials_grant_or_token() {
        struct FailingSigner;
        impl Signer for FailingSigner {
            fn sign(&self, _key: KeyId, _input: SigningInput) -> PortFuture<'_, Signature> {
                Box::pin(async { Err(crate::fault::Unavailable::new("signer")) })
            }
        }

        let service = Client::build(ClientSpec::service(
            ClientId::parse("billing-svc").unwrap(),
            Scope::parse("billing:read").unwrap(),
            Audience::parse(&["https://billing.example.test"]).unwrap(),
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"svc-secret")),
        ))
        .unwrap();
        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy();
        let clients = FixtureClients::new(vec![service]);
        let grants = FixtureGrants::new();
        let signer = FailingSigner;
        let active_key = ActiveSigningKey::new(KeyId::parse("srv-2026").unwrap(), Algorithm::Es256);
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
        let quota = FixtureQuotaLimiter::new();
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = CoreTokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            grants: &grants,
            replay: &grants,
            signer: &signer,
            key: &active_key,
            quota: &quota,
            entropy,
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };
        let basic = format!("Basic {}", STANDARD.encode("billing-svc:svc-secret"));

        let fault = block_on(issue_client_credentials(
            &caps,
            Some(&basic),
            None,
            "grant_type=client_credentials&scope=billing:read",
        ))
        .expect_err("signer outage must return a fault");
        assert_eq!(
            fault,
            Fault::Unavailable(crate::fault::Unavailable::new("signer"))
        );
        assert_eq!(
            grants.client_grant_count(),
            0,
            "signer outage must not persist an orphaned client_credentials grant"
        );
        assert_eq!(
            grants.token_count(),
            0,
            "signer outage must not persist an orphaned access token record"
        );
    }
}
