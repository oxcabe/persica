//! The OAuth 2.0 token revocation endpoint (RFC 7009).
//!
//! A client submits a refresh token or an access token to invalidate the
//! owning grant. Both public clients (identified by `client_id`) and
//! confidential clients (authenticated via HTTP Basic) can revoke tokens that
//! belong to them.
//!
//! # Security invariant
//!
//! Revoking either a refresh token or a tracked ES256 access token revokes the
//! entire owning grant via [`crate::Grants::revoke`]. Submitting an unknown,
//! expired, already-revoked, malformed, or cross-client token performs no
//! mutation on another client's grant and still returns `Granted(())` (HTTP
//! 200), preventing a token-existence oracle while auditing cross-client
//! attempts as [`AuditEvent::RevocationClientMismatch`].

use crate::audit::{AuditEvent, AuditTrail, Decision, RevocationReason};
use crate::caps::{ClientAuthCaps, TokenValidationCaps};
use crate::client_auth::{self, AuthPolicy, ClientAuthOutcome};
use crate::digest::TokenHash;
use crate::entropy::RefreshToken;
use crate::fault::Fault;
use crate::grant::{TokenLookup, TokenRecord};
use crate::jwt;
use crate::outcome::{ErrorCode, ProtocolError};
use crate::wire::Form;

/// The form field that carries the token to revoke (RFC 7009 section 2.1).
pub const TOKEN_FIELD: &str = "token";

/// The optional form field that hints at the submitted token type (RFC 7009
/// section 2.1).
pub const TOKEN_TYPE_HINT_FIELD: &str = "token_type_hint";

/// The hint value naming an access token.
pub const HINT_ACCESS_TOKEN: &str = "access_token";

/// The hint value naming a refresh token.
pub const HINT_REFRESH_TOKEN: &str = "refresh_token";

/// The denial returned when a required parameter is absent or the form is
/// malformed.
const INVALID_REQUEST: ProtocolError = ProtocolError::new(ErrorCode::InvalidRequest);

/// Revokes a refresh token or access token belonging to the calling client.
///
/// # Security invariant
///
/// Authenticates the calling client before consulting the grant store or key
/// directory. Ignores unrecognized `token_type_hint` values and searches
/// across both refresh tokens and ES256 access tokens regardless of hint per
/// RFC 7009 section 2.2. Never revokes a grant owned by another client.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with `client_lookup`, `grants`,
/// `replay_store`, or `key_directory` when the corresponding capability cannot
/// be reached.
pub async fn revoke(
    caps: &TokenValidationCaps<'_>,
    auth_header: Option<&str>,
    body: &str,
) -> Result<Decision<()>, Fault> {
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
        AuthPolicy::PublicOrConfidential,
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

    // RFC 7009 section 2.2: unknown hints are ignored and the server searches
    // across all supported token types even when the hint names the other type.
    let hint_is_access = form.value(TOKEN_TYPE_HINT_FIELD) == Some(HINT_ACCESS_TOKEN);
    let resolved = if hint_is_access {
        match resolve_access(caps, raw_token).await? {
            Some(record) => Some(record),
            None => resolve_refresh(caps, raw_token).await?,
        }
    } else {
        match resolve_refresh(caps, raw_token).await? {
            Some(record) => Some(record),
            None => resolve_access(caps, raw_token).await?,
        }
    };

    let Some(record) = resolved else {
        return Ok(Decision::granted((), audit));
    };

    if record.client() != caller.id() {
        audit.push(AuditEvent::revocation_client_mismatch(
            record.grant_id(),
            caller.id(),
        ));
        return Ok(Decision::granted((), audit));
    }

    caps.grants
        .revoke(*record.grant_id())
        .await
        .map_err(|_| Fault::unavailable("grants"))?;
    audit.push(AuditEvent::token_revoked(
        record.grant_id(),
        caller.id(),
        record.kind(),
    ));
    audit.push(AuditEvent::grant_revoked(
        record.grant_id(),
        RevocationReason::ClientRevocation,
    ));
    Ok(Decision::granted((), audit))
}

/// Attempts to parse and resolve `raw_token` as an opaque refresh token.
async fn resolve_refresh(
    caps: &TokenValidationCaps<'_>,
    raw_token: &str,
) -> Result<Option<TokenRecord>, Fault> {
    let Ok(refresh) = RefreshToken::parse(raw_token) else {
        return Ok(None);
    };
    match caps
        .grants
        .resolve(TokenHash::from_refresh_token(&refresh))
        .await
        .map_err(|_| Fault::unavailable("grants"))?
    {
        TokenLookup::Active(record) => Ok(Some(record)),
        TokenLookup::Unknown | TokenLookup::Inactive { .. } => Ok(None),
    }
}

/// Attempts to verify and resolve `raw_token` as an ES256 `at+jwt` access
/// token.
async fn resolve_access(
    caps: &TokenValidationCaps<'_>,
    raw_token: &str,
) -> Result<Option<TokenRecord>, Fault> {
    if !raw_token.contains('.') {
        return Ok(None);
    }
    let keys = caps
        .keys
        .keys()
        .await
        .map_err(|_| Fault::unavailable("key_directory"))?;
    let Ok(token) = jwt::VerifiedAccessToken::verify_ignoring_expiry(raw_token, caps.issuer, &keys)
    else {
        return Ok(None);
    };
    match caps
        .grants
        .resolve(TokenHash::from_token_id(token.jti()))
        .await
        .map_err(|_| Fault::unavailable("grants"))?
    {
        TokenLookup::Active(record) => Ok(Some(record)),
        TokenLookup::Unknown | TokenLookup::Inactive { .. } => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audience::Audience;
    use crate::caps::{FederationCaps, TokenCaps};
    use crate::client::{Client, ClientAuth, ClientId, ClientSecretHash, ClientSpec, ClientType};
    use crate::digest::CodeHash;
    use crate::entropy::{AuthorizationCode, Entropy, IDENTIFIER_LENGTH};
    use crate::grant::{CodeBinding, Consent, Grant, GrantId, TokenKind};
    use crate::issuer::Issuer;
    use crate::key::{KeyId, PublicKey, PublicKeySet};
    use crate::port::{Creation, Grants as _, PortFuture, Signer};
    use crate::principal::PrincipalId;
    use crate::redirect::RegisteredRedirects;
    use crate::scope::Scope;
    use crate::session::Challenge;
    use crate::signature::{Signature, SigningInput};
    use crate::test_support::{
        FixtureClients, FixtureExternalKeys, FixtureGrants, FixtureKeys, FixtureQuotaLimiter,
        FixtureTrustedIssuers, SequenceSource, block_on, default_policy,
    };
    use crate::time::{Lifetime, Timestamp};
    use crate::token::{self, TokenOutcome, TokenResponse};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    const NOW: i64 = 1_700_000_000_000;
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const CONF_SECRET: &str = "confidential-revoke-secret-value";

    struct TestSigner(carozo_crypto::Es256SigningKey);

    impl Signer for TestSigner {
        fn sign(&self, _key: KeyId, input: SigningInput) -> PortFuture<'_, Signature> {
            let sig = self.0.sign(input.as_bytes());
            Box::pin(async move { Ok(Signature::from_bytes(sig)) })
        }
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
        let signing = carozo_crypto::Es256SigningKey::from_scalar([13u8; 32]).unwrap();
        let (x, y) = signing.public_key().coordinates();
        let keys = FixtureKeys::published(PublicKeySet::single(
            PublicKey::es256(key_id.clone(), x, y).unwrap(),
        ));

        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let scope = Scope::parse("example:read").unwrap();
        let aud = Audience::parse(&["https://api.example.test"]).unwrap();
        let public = Client::new(
            ClientId::parse("public-app").unwrap(),
            redirects.clone(),
            scope.clone(),
            aud.clone(),
        );
        let other = Client::new(
            ClientId::parse("other-app").unwrap(),
            redirects.clone(),
            scope.clone(),
            aud.clone(),
        );
        let mut conf_spec =
            ClientSpec::interactive(ClientId::parse("conf-app").unwrap(), redirects, scope, aud);
        conf_spec.auth =
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(CONF_SECRET.as_bytes()));
        let confidential = Client::build(conf_spec).unwrap();

        (
            issuer,
            key_id,
            FixtureClients::new(vec![public, other, confidential]),
            FixtureGrants::new(),
            keys,
            TestSigner(signing),
            SequenceSource::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn issue_tokens(
        issuer: &Issuer,
        key_id: &KeyId,
        clients: &FixtureClients,
        grants: &FixtureGrants,
        signer: &TestSigner,
        source: &SequenceSource,
        client_id: &str,
        auth_header: Option<&str>,
    ) -> (GrantId, TokenResponse) {
        let entropy = Entropy::new(source);
        let code: AuthorizationCode = entropy.authorization_code().unwrap();
        let grant_id = GrantId::new([21u8; IDENTIFIER_LENGTH]);
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let grant = Grant::new(
            grant_id,
            Consent::new(
                crate::client::ClientIdentifier::parse_protocol(client_id).unwrap(),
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
        let mut body = format!(
            "grant_type=authorization_code&code={}&redirect_uri=https://client.example/cb&code_verifier={VERIFIER}",
            code.encode().as_str()
        );
        if auth_header.is_none() {
            body.push_str(&format!("&client_id={client_id}"));
        }
        let tokens = block_on(token::exchange(&caps, auth_header, None, &body))
            .unwrap()
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .unwrap();
        (grant_id, tokens)
    }

    #[test]
    fn revoking_refresh_or_access_token_revokes_the_owning_grant() {
        // Case 1: public client revokes refresh token (even with opposite hint).
        let (issuer, key_id, clients, grants, keys, signer, source) = setup();
        let (grant_id, tokens) = issue_tokens(
            &issuer,
            &key_id,
            &clients,
            &grants,
            &signer,
            &source,
            "public-app",
            None,
        );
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
        let decision = block_on(revoke(
            &caps,
            None,
            &format!(
                "client_id=public-app&token={}&token_type_hint=access_token",
                rt.as_str()
            ),
        ))
        .unwrap();
        assert!(decision.outcome.is_granted());
        assert_eq!(
            decision.audit.events(),
            [
                AuditEvent::token_revoked(
                    &grant_id,
                    &crate::client::ClientIdentifier::parse_protocol("public-app").unwrap(),
                    TokenKind::Refresh
                ),
                AuditEvent::grant_revoked(&grant_id, RevocationReason::ClientRevocation),
            ]
        );
        assert!(matches!(
            block_on(grants.resolve(TokenHash::from_refresh_token(
                tokens.refresh_token().unwrap()
            )))
            .unwrap(),
            TokenLookup::Inactive { .. }
        ));

        // Case 2: confidential client revokes access token (with unknown hint ignored).
        let (issuer, key_id, clients, grants, keys, signer, source) = setup();
        let basic = format!(
            "Basic {}",
            STANDARD.encode(format!("conf-app:{CONF_SECRET}"))
        );
        let (grant_id, tokens) = issue_tokens(
            &issuer,
            &key_id,
            &clients,
            &grants,
            &signer,
            &source,
            "conf-app",
            Some(&basic),
        );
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
        let decision = block_on(revoke(
            &caps,
            Some(&basic),
            &format!(
                "token={}&token_type_hint=unknown_future_hint",
                tokens.access_token().as_str()
            ),
        ))
        .unwrap();
        assert!(decision.outcome.is_granted());
        assert!(decision.audit.events().contains(&AuditEvent::token_revoked(
            &grant_id,
            &crate::client::ClientIdentifier::parse_protocol("conf-app").unwrap(),
            TokenKind::Access
        )));
        // Revoking the access token also revoked the grant's refresh token.
        assert!(matches!(
            block_on(grants.resolve(TokenHash::from_refresh_token(
                tokens.refresh_token().unwrap()
            )))
            .unwrap(),
            TokenLookup::Inactive { .. }
        ));
    }

    #[test]
    fn cross_client_revocation_returns_200_without_revoking_victim_grant() {
        let (issuer, key_id, clients, grants, keys, signer, source) = setup();
        let (grant_id, tokens) = issue_tokens(
            &issuer,
            &key_id,
            &clients,
            &grants,
            &signer,
            &source,
            "public-app",
            None,
        );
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

        let decision = block_on(revoke(
            &caps,
            None,
            &format!("client_id=other-app&token={}", rt.as_str()),
        ))
        .unwrap();
        assert!(decision.outcome.is_granted());
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::revocation_client_mismatch(
                &grant_id,
                &crate::client::ClientIdentifier::parse_protocol("other-app").unwrap()
            )]
        );
        // Victim's grant remains active.
        assert!(matches!(
            block_on(grants.resolve(TokenHash::from_refresh_token(
                tokens.refresh_token().unwrap()
            )))
            .unwrap(),
            TokenLookup::Active(_)
        ));
    }

    #[test]
    fn unknown_token_returns_ok_and_missing_token_or_bad_auth_denies() {
        let (issuer, _key_id, clients, grants, keys, _signer, _source) = setup();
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

        // Unknown token -> 200 OK.
        let decision = block_on(revoke(
            &caps,
            None,
            "client_id=public-app&token=not-a-real-token",
        ))
        .unwrap();
        assert!(decision.outcome.is_granted());

        // Missing token -> 400 invalid_request.
        let decision = block_on(revoke(&caps, None, "client_id=public-app")).unwrap();
        assert_eq!(
            decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidRequest)
        );

        // Wrong confidential secret -> 401 invalid_client.
        let bad_basic = format!("Basic {}", STANDARD.encode("conf-app:wrong"));
        let decision = block_on(revoke(&caps, Some(&bad_basic), "token=abc")).unwrap();
        assert_eq!(
            decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidClient)
        );
    }
}
