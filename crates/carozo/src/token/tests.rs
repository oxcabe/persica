use super::*;
use crate::audience::Audience;
use crate::authorize::{self, AuthorizeOutcome, ConsentOutcome, DECISION_FIELD};
use crate::caps::{AuthorizeCaps, ConsentCaps};
use crate::client::{
    AllowedGrants, Client, ClientAuth, ClientId, ClientSecretHash, ClientSpec, ClientType,
};
use crate::dpop::DpopNonceKey;
use crate::entropy::{Entropy, IDENTIFIER_LENGTH, TokenId};
use crate::fault::Unavailable;
use crate::grant::Consent;
use crate::issuer::Issuer;
use crate::key::KeyId;
use crate::policy::Policy;
use crate::port::{Creation, PortFuture, Sessions, Signer};
use crate::principal::PrincipalId;
use crate::redirect::RegisteredRedirects;
use crate::session::ParkedHandle;
use crate::signature::Signature;
use crate::signin::HANDLE_FIELD;
use crate::test_support::{
    FixtureClients, FixtureExternalKeys, FixtureGrants, FixtureKeys, FixtureQuotaLimiter,
    FixtureSessions, FixtureTrustedIssuers, SequenceSource, block_on, default_policy,
};
use crate::time::{Lifetime, Timestamp, to_numeric_date};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use proptest::prelude::*;

const NOW: i64 = 1_700_000_000_000;
const CLIENT_ID: &str = "sample-app";
const OTHER_CLIENT_ID: &str = "other-app";
const CONFIDENTIAL_CLIENT_ID: &str = "conf-app";
const CONFIDENTIAL_SECRET: &str = "super-secret-confidential-client-key";
const PRINCIPAL: &str = "demo";
const REDIRECT: &str = "https://client.example/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const KEY: &str = "2026-11-signing";
const SCALAR: [u8; 32] = [7u8; 32];

struct FixtureSigner {
    key: carozo_crypto::Es256SigningKey,
    available: bool,
}

impl FixtureSigner {
    fn new() -> FixtureSigner {
        FixtureSigner {
            key: carozo_crypto::Es256SigningKey::from_scalar(SCALAR)
                .expect("the fixture scalar is in range"),
            available: true,
        }
    }

    fn public_key(&self) -> carozo_crypto::Es256PublicKey {
        self.key.public_key()
    }
}

impl Signer for FixtureSigner {
    fn sign(&self, _key: KeyId, input: SigningInput) -> PortFuture<'_, Signature> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_signer")) });
        }
        let signature = self.key.sign(input.as_bytes());
        Box::pin(async move { Ok(Signature::from_bytes(signature)) })
    }
}

struct Harness {
    issuer: Issuer,
    policy: Policy,
    key: crate::key::ActiveSigningKey,
    clients: FixtureClients,
    sessions: FixtureSessions,
    grants: FixtureGrants,
    signer: FixtureSigner,
    source: SequenceSource,
}

impl Harness {
    fn new() -> Harness {
        Harness::with_policy(default_policy())
    }

    fn with_policy(policy: Policy) -> Harness {
        Harness {
            issuer: Issuer::parse("https://issuer.example").expect("an https issuer"),
            policy,
            key: crate::key::ActiveSigningKey::new(
                KeyId::parse(KEY).expect("a valid identifier"),
                crate::key::Algorithm::Es256,
            ),
            clients: FixtureClients::new(vec![client(), other_client(), confidential_client()]),
            sessions: FixtureSessions::new(),
            grants: FixtureGrants::new(),
            signer: FixtureSigner::new(),
            source: SequenceSource::default(),
        }
    }

    fn approve_for(&self, client_id: &str, scope: &str) -> AuthorizationCode {
        let entropy = Entropy::new(&self.source);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let begin = AuthorizeCaps {
            now: Timestamp::from_millis(NOW),
            policy: &self.policy,
            issuer: &self.issuer,
            clients: &self.clients,
            client_metadata: &client_metadata,
            sessions: &self.sessions,
            par: &self.sessions,
            entropy,
        };
        let query = format!(
            "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}\
             &scope={scope}&state=state-1&code_challenge={CHALLENGE}\
             &code_challenge_method=S256"
        );
        let decision =
            block_on(authorize::begin(&begin, &query, None)).expect("the fixture answers");
        let form = decision
            .outcome
            .granted()
            .and_then(AuthorizeOutcome::form)
            .expect("the request is parked");
        let request = self
            .sessions
            .request(form.handle())
            .expect("the store holds the parked request");

        let handle = ParkedHandle::new([11u8; IDENTIFIER_LENGTH]);
        let consent = request.awaiting_consent(
            PrincipalId::parse(PRINCIPAL).expect("a valid identifier"),
            crate::session::AuthContext::new(
                Timestamp::from_millis(NOW),
                AuthStrength::password_only(),
            ),
        );
        assert_eq!(
            block_on(self.sessions.park(
                handle.clone(),
                consent,
                Timestamp::from_millis(NOW),
                expires()
            ))
            .expect("the fixture parks"),
            Creation::Created
        );

        let caps = ConsentCaps {
            now: Timestamp::from_millis(NOW),
            policy: &self.policy,
            issuer: &self.issuer,
            clients: &self.clients,
            client_metadata: &client_metadata,
            sessions: &self.sessions,
            grants: &self.grants,
            entropy: Entropy::new(&self.source),
        };
        let body = format!(
            "{HANDLE_FIELD}={}&{DECISION_FIELD}=approve",
            handle.encode()
        );
        let form = Form::parse(&body).expect("the fixture consent body is a valid form");
        let decision =
            block_on(crate::authorize::decide(&caps, &form)).expect("the fixture answers");
        let redirect = decision
            .outcome
            .granted()
            .and_then(ConsentOutcome::redirect)
            .expect("the person approved");
        redirect.code().clone()
    }

    fn approve(&self) -> AuthorizationCode {
        self.approve_for(CLIENT_ID, "example:read")
    }

    fn exchange_with_auth_at(
        &self,
        auth_header: Option<&str>,
        body: &str,
        now: Timestamp,
    ) -> Result<Decision<TokenOutcome>, Fault> {
        let entropy = Entropy::new(&self.source);
        let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
        let key_dir = FixtureKeys::unavailable();
        let trusted_issuers = FixtureTrustedIssuers::empty();
        let external_keys = FixtureExternalKeys::empty();
        let quota = FixtureQuotaLimiter::new();
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = TokenCaps {
            now,
            policy: &self.policy,
            issuer: &self.issuer,
            clients: &self.clients,
            client_metadata: &client_metadata,
            grants: &self.grants,
            replay: &self.grants,
            signer: &self.signer,
            key: &self.key,
            federation: crate::caps::FederationCaps {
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
        block_on(exchange(&caps, auth_header, None, body))
    }

    fn exchange_at(&self, body: &str, now: Timestamp) -> Result<Decision<TokenOutcome>, Fault> {
        self.exchange_with_auth_at(None, body, now)
    }

    fn exchange(&self, body: &str) -> Result<Decision<TokenOutcome>, Fault> {
        self.exchange_at(body, Timestamp::from_millis(NOW))
    }
}

fn client() -> Client {
    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("a registered redirect");
    Client::new(
        ClientId::parse(CLIENT_ID).expect("a valid identifier"),
        redirects,
        Scope::parse("example:read example:write").expect("a valid scope"),
        Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
    )
}

fn other_client() -> Client {
    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("a registered redirect");
    Client::new(
        ClientId::parse(OTHER_CLIENT_ID).expect("a valid identifier"),
        redirects,
        Scope::parse("example:read example:write").expect("a valid scope"),
        Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
    )
}

fn confidential_client() -> Client {
    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("a registered redirect");
    let mut spec = ClientSpec::interactive(
        ClientId::parse(CONFIDENTIAL_CLIENT_ID).expect("a valid identifier"),
        redirects,
        Scope::parse("example:read example:write").expect("a valid scope"),
        Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
    );
    spec.auth = ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(
        CONFIDENTIAL_SECRET.as_bytes(),
    ));
    Client::build(spec).expect("valid confidential client")
}

fn basic_header(id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

fn expires() -> Timestamp {
    Timestamp::from_millis(NOW)
        .checked_add(Lifetime::from_millis(600_000))
        .expect("the fixture window is in range")
}

fn access_expiry() -> Timestamp {
    Timestamp::from_millis(NOW)
        .checked_add(Lifetime::from_millis(900_000))
        .expect("the fixture window is in range")
}

fn body(code: &str) -> String {
    format!(
        "{GRANT_TYPE_FIELD}={GRANT_TYPE_AUTHORIZATION_CODE}&{CODE_FIELD}={code}\
         &{CLIENT_ID_FIELD}={CLIENT_ID}&{REDIRECT_URI_FIELD}={REDIRECT}\
         &{CODE_VERIFIER_FIELD}={VERIFIER}"
    )
}

fn refresh_body(token: &str, client_id: Option<&str>, scope: Option<&str>) -> String {
    let mut out =
        format!("{GRANT_TYPE_FIELD}={GRANT_TYPE_REFRESH_TOKEN}&{REFRESH_TOKEN_FIELD}={token}");
    if let Some(client) = client_id {
        out.push_str(&format!("&{CLIENT_ID_FIELD}={client}"));
    }
    if let Some(scope) = scope {
        out.push_str(&format!("&{SCOPE_FIELD}={scope}"));
    }
    out
}

fn with(body: &str, name: &str, value: &str) -> String {
    body.split('&')
        .map(|field| {
            if field.starts_with(&format!("{name}=")) {
                format!("{name}={value}")
            } else {
                field.to_owned()
            }
        })
        .collect::<Vec<String>>()
        .join("&")
}

fn without(body: &str, name: &str) -> String {
    body.split('&')
        .filter(|field| !field.starts_with(&format!("{name}=")))
        .collect::<Vec<&str>>()
        .join("&")
}

fn token_of(decision: Decision<TokenOutcome>) -> Option<TokenResponse> {
    decision
        .outcome
        .granted()
        .and_then(TokenOutcome::into_issued)
}

fn decode(token: &str) -> (serde_json::Value, serde_json::Value, String) {
    let segments: Vec<&str> = token.split('.').collect();
    assert_eq!(segments.len(), 3, "a compact token has three segments");
    let header = URL_SAFE_NO_PAD
        .decode(segments[0])
        .expect("the header segment decodes");
    let payload = URL_SAFE_NO_PAD
        .decode(segments[1])
        .expect("the payload segment decodes");
    (
        serde_json::from_slice(&header).expect("the header is JSON"),
        serde_json::from_slice(&payload).expect("the claims are JSON"),
        format!("{}.{}", segments[0], segments[1]),
    )
}

fn signature_of(token: &str) -> Signature {
    let segments: Vec<&str> = token.split('.').collect();
    Signature::from_base64url(segments[2]).expect("the signature is in the JWS form")
}

#[test]
fn pkce_rfc_7636_appendix_b_vector_completes_the_flow_with_refresh_token() {
    let harness = Harness::new();
    let code = harness.approve();
    let decision = harness
        .exchange(&body(&code.encode()))
        .expect("the fixture answers");
    let events = decision.audit.events().to_vec();
    let response = token_of(decision).expect("the exchange succeeds");

    let grant = harness.grants.only_grant();
    assert_eq!(grant.consent().client().as_str(), CLIENT_ID);
    assert_eq!(grant.consent().principal().as_str(), PRINCIPAL);
    assert_eq!(grant.consent().scopes().to_string(), "example:read");
    assert_eq!(
        grant.consent().audience().to_string(),
        "https://api.example.test"
    );
    assert_eq!(grant.binding().challenge().as_str(), CHALLENGE);
    assert_eq!(grant.binding().redirect().as_str(), REDIRECT);
    assert_eq!(grant.code(), CodeHash::from_code(&code));

    let token = response.access_token().as_str();
    let (header, claims, signed) = decode(token);
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(header["kid"], KEY);
    assert_eq!(claims["iss"], "https://issuer.example");
    assert_eq!(claims["sub"], PRINCIPAL);
    assert_eq!(claims["client_id"], CLIENT_ID);
    assert_eq!(claims["aud"], "https://api.example.test");
    assert_eq!(claims["scope"], "example:read");
    assert_eq!(claims["iat"], to_numeric_date(Timestamp::from_millis(NOW)));
    assert_eq!(claims["exp"], to_numeric_date(access_expiry()));

    // Per-token `jti` is a freshly minted 128-bit TokenId distinct from GrantId.
    let jti = claims["jti"].as_str().expect("jti string");
    assert!(TokenId::parse(jti).is_ok());
    assert_ne!(jti, grant.id().encode());

    assert!(
        harness.signer.public_key().verify(
            signed.as_bytes(),
            signature_of(token).as_bytes().try_into().unwrap(),
        ),
        "the fixture key verifies the token"
    );

    assert_eq!(response.token_type(), TOKEN_TYPE_BEARER);
    assert_eq!(response.expires_in(), Lifetime::from_millis(900_000));
    assert_eq!(
        response.scope().map(ToString::to_string).as_deref(),
        Some("example:read"),
    );
    assert!(
        response.refresh_token().is_some(),
        "default client policy issues a rotating refresh token"
    );
    assert_eq!(
        events,
        [
            AuditEvent::code_redeemed(&grant),
            AuditEvent::token_issued(&grant)
        ]
    );
}

#[test]
fn a_second_redemption_revokes_the_grant_and_invalidates_refresh_tokens() {
    let harness = Harness::new();
    let code = harness.approve().encode();
    let first = token_of(harness.exchange(&body(&code)).expect("the fixture answers"))
        .expect("first exchange succeeds");
    let refresh = first.refresh_token().expect("refresh token").encode();

    let decision = harness.exchange(&body(&code)).expect("the fixture answers");
    assert_eq!(
        decision.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidGrant)
    );
    let grant_id = *harness.grants.only_grant().id();
    assert_eq!(
        decision.audit.events(),
        [
            AuditEvent::code_replayed(&grant_id),
            AuditEvent::grant_revoked(&grant_id, RevocationReason::CodeReplayed),
        ],
    );

    // Because code replay revoked the grant, the previously issued refresh
    // token is now dead.
    let refresh_after_replay = harness
        .exchange(&refresh_body(&refresh, Some(CLIENT_ID), None))
        .expect("the fixture answers");
    assert_eq!(
        refresh_after_replay
            .outcome
            .denial()
            .map(ProtocolError::code),
        Some(ErrorCode::InvalidGrant)
    );
}

#[test]
fn refresh_token_rotates_narrows_scope_and_revokes_grant_on_replay() {
    let harness = Harness::new();
    let code = harness
        .approve_for(CLIENT_ID, "example:read example:write")
        .encode();
    let first = token_of(harness.exchange(&body(&code)).expect("exchange succeeds"))
        .expect("token response");
    let (_, first_claims, _) = decode(first.access_token().as_str());
    let rt0 = first.refresh_token().expect("rt0").encode();

    // Requesting an excessive scope returns invalid_scope without rotating rt0.
    let widened = harness
        .exchange(&refresh_body(&rt0, Some(CLIENT_ID), Some("admin")))
        .expect("answers");
    assert_eq!(
        widened.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidScope)
    );

    // Refreshing with a narrowed scope succeeds and produces a fresh jti and rt1.
    let rotated = harness
        .exchange(&refresh_body(&rt0, Some(CLIENT_ID), Some("example:read")))
        .expect("answers");
    let grant_id = *harness.grants.only_grant().id();
    assert_eq!(
        rotated.audit.events(),
        [
            AuditEvent::refresh_token_rotated(
                &grant_id,
                &crate::client::ClientIdentifier::parse_protocol(CLIENT_ID).unwrap(),
            ),
            AuditEvent::token_issued_for(
                &grant_id,
                &crate::client::ClientIdentifier::parse_protocol(CLIENT_ID).unwrap(),
            ),
        ]
    );
    let second = token_of(rotated).expect("rotated response");
    assert_eq!(
        second.scope().map(ToString::to_string).as_deref(),
        Some("example:read")
    );
    let (_, second_claims, _) = decode(second.access_token().as_str());
    assert_ne!(first_claims["jti"], second_claims["jti"]);
    assert_eq!(second_claims["scope"], "example:read");
    let rt1 = second.refresh_token().expect("rt1").encode();
    assert_ne!(rt0, rt1);

    // Refreshing rt1 without `scope` restores the original consented scopes.
    let third = token_of(
        harness
            .exchange(&refresh_body(&rt1, Some(CLIENT_ID), None))
            .expect("answers"),
    )
    .expect("rt1 rotates");
    assert_eq!(
        third.scope().map(ToString::to_string).as_deref(),
        Some("example:read example:write")
    );
    let rt2 = third.refresh_token().expect("rt2").encode();

    // Replaying rt0 revokes the entire grant and kills successor rt2.
    let replay = harness
        .exchange(&refresh_body(&rt0, Some(CLIENT_ID), None))
        .expect("answers");
    assert_eq!(
        replay.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidGrant)
    );
    assert_eq!(
        replay.audit.events(),
        [
            AuditEvent::refresh_token_replayed(&grant_id),
            AuditEvent::grant_revoked(&grant_id, RevocationReason::RefreshTokenReplayed),
        ]
    );

    let successor = harness
        .exchange(&refresh_body(&rt2, Some(CLIENT_ID), None))
        .expect("answers");
    assert_eq!(
        successor.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidGrant)
    );
}

#[test]
fn confidential_client_authenticates_with_basic_and_refuses_public_form() {
    let harness = Harness::new();
    let code = harness
        .approve_for(CONFIDENTIAL_CLIENT_ID, "example:read")
        .encode();
    let conf_body = format!(
        "{GRANT_TYPE_FIELD}={GRANT_TYPE_AUTHORIZATION_CODE}&{CODE_FIELD}={}\
         &{REDIRECT_URI_FIELD}={REDIRECT}&{CODE_VERIFIER_FIELD}={VERIFIER}",
        code.as_str()
    );

    // Without Basic header, confidential client is refused without burning the code.
    let without_auth = harness
        .exchange(&format!(
            "{conf_body}&{CLIENT_ID_FIELD}={CONFIDENTIAL_CLIENT_ID}"
        ))
        .expect("answers");
    assert_eq!(
        without_auth.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidClient)
    );

    // Wrong secret is refused without burning the code.
    let wrong_secret = harness
        .exchange_with_auth_at(
            Some(&basic_header(CONFIDENTIAL_CLIENT_ID, "wrong-secret")),
            &conf_body,
            Timestamp::from_millis(NOW),
        )
        .expect("answers");
    assert_eq!(
        wrong_secret.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidClient)
    );

    // Correct Basic secret redeems the unburned code and mints tokens.
    let granted = harness
        .exchange_with_auth_at(
            Some(&basic_header(CONFIDENTIAL_CLIENT_ID, CONFIDENTIAL_SECRET)),
            &conf_body,
            Timestamp::from_millis(NOW),
        )
        .expect("answers");
    assert!(
        granted
            .audit
            .events()
            .contains(&AuditEvent::client_authenticated(&confidential_client()))
    );
    let tokens = token_of(granted).expect("confidential exchange succeeds");
    let rt0 = tokens.refresh_token().expect("rt0").encode();

    // Refreshing with Basic auth succeeds.
    let refreshed = harness
        .exchange_with_auth_at(
            Some(&basic_header(CONFIDENTIAL_CLIENT_ID, CONFIDENTIAL_SECRET)),
            &refresh_body(&rt0, None, None),
            Timestamp::from_millis(NOW),
        )
        .expect("answers");
    assert!(refreshed.outcome.is_granted());
}

#[test]
fn client_with_refresh_tokens_disabled_receives_access_token_only() {
    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("a registered redirect");
    let mut spec = ClientSpec::interactive(
        ClientId::parse(CLIENT_ID).expect("a valid identifier"),
        redirects,
        Scope::parse("example:read example:write").expect("a valid scope"),
        Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
    );
    spec.allowed_grants = AllowedGrants::parse_slice(&["authorization_code"]).unwrap();
    let no_refresh = Client::build(spec).expect("valid client");
    let harness = Harness {
        clients: FixtureClients::new(vec![no_refresh]),
        ..Harness::new()
    };
    let code = harness.approve().encode();
    let response = token_of(harness.exchange(&body(&code)).expect("answers")).expect("granted");
    assert!(response.refresh_token().is_none());
}

#[test]
fn a_client_mismatch_is_refused() {
    let harness = Harness::new();
    let code = harness.approve().encode();
    let request = with(&body(&code), CLIENT_ID_FIELD, OTHER_CLIENT_ID);
    let decision = harness.exchange(&request).expect("the fixture answers");
    assert_eq!(
        decision.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidGrant)
    );
    assert_eq!(
        decision.audit.events(),
        [AuditEvent::client_mismatch(
            harness.grants.only_grant().id()
        )]
    );
}

#[test]
fn a_redirect_mismatch_is_refused() {
    for value in [
        "https://client.example/other",
        "https://client.example/callback/extra",
        "https://client.example/callback/",
    ] {
        let harness = Harness::new();
        let code = harness.approve().encode();
        let request = with(&body(&code), REDIRECT_URI_FIELD, value);
        let decision = harness.exchange(&request).expect("the fixture answers");
        assert_eq!(
            decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidGrant),
            "the redirect {value:?}"
        );
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::redirect_mismatch(
                harness.grants.only_grant().id()
            )]
        );
    }

    let harness = Harness::new();
    let request = with(&body(&harness.approve().encode()), REDIRECT_URI_FIELD, "");
    assert!(
        harness
            .exchange(&request)
            .expect("the fixture answers")
            .outcome
            .is_granted()
    );
}

#[test]
fn pkce_omitted_or_wrong_verifier_is_refused() {
    for (verifier, mismatch) in [
        ("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXj", true),
        ("short", false),
        ("", false),
    ] {
        let harness = Harness::new();
        let code = harness.approve().encode();
        let request = with(&body(&code), CODE_VERIFIER_FIELD, verifier);
        let decision = harness.exchange(&request).expect("the fixture answers");
        assert_eq!(
            decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidGrant),
            "the verifier {verifier:?} is refused"
        );
        let expected = if mismatch {
            vec![AuditEvent::verifier_mismatch(
                harness.grants.only_grant().id(),
            )]
        } else {
            vec![AuditEvent::verifier_missing(
                harness.grants.only_grant().id(),
            )]
        };
        assert_eq!(decision.audit.events(), expected.as_slice());
    }

    let harness = Harness::new();
    let code = harness.approve().encode();
    let request = without(&body(&code), CODE_VERIFIER_FIELD);
    let decision = harness.exchange(&request).expect("the fixture answers");
    assert_eq!(
        decision.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidGrant),
    );
    assert_eq!(
        decision.audit.events(),
        [AuditEvent::verifier_missing(
            harness.grants.only_grant().id()
        )]
    );
}

#[test]
fn an_expired_code_is_refused() {
    let harness = Harness::new();
    let code = harness.approve().encode();
    let decision = harness
        .exchange_at(&body(&code), expires())
        .expect("the fixture answers");
    assert_eq!(
        decision.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidGrant)
    );
    assert_eq!(
        decision.audit.events(),
        [AuditEvent::code_expired(harness.grants.only_grant().id())]
    );

    let harness = Harness::new();
    let code = harness.approve().encode();
    let before = Timestamp::from_millis(expires().as_millis() - 1);
    assert!(
        harness
            .exchange_at(&body(&code), before)
            .expect("the fixture answers")
            .outcome
            .is_granted()
    );
}

#[test]
fn an_expired_refresh_token_is_refused_at_the_absolute_grant_ceiling() {
    let harness = Harness::new();
    let code = harness.approve().encode();
    let initial = token_of(harness.exchange(&body(&code)).expect("answers")).expect("granted");
    let rt0 = initial.refresh_token().expect("rt0").encode();
    let ceiling = Timestamp::from_millis(NOW)
        .checked_add(harness.policy.refresh_token_lifetime())
        .unwrap();

    let expired = harness
        .exchange_at(&refresh_body(&rt0, Some(CLIENT_ID), None), ceiling)
        .expect("answers");
    assert_eq!(
        expired.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidGrant)
    );
    assert_eq!(
        expired.audit.events(),
        [AuditEvent::refresh_token_expired(
            harness.grants.only_grant().id()
        )]
    );
}

#[test]
fn an_unknown_or_malformed_code_is_refused() {
    let harness = Harness::new();
    for code in [
        "A".repeat(43),
        "not-a-code".to_owned(),
        format!("{}A", "A".repeat(43)),
    ] {
        let decision = harness.exchange(&body(&code)).expect("the fixture answers");
        assert_eq!(
            decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidGrant),
            "the code {code:?} is refused"
        );
        assert!(decision.audit.is_empty(), "a guess records no event");
    }

    let decision = harness.exchange(&body("")).expect("the fixture answers");
    assert_eq!(
        decision.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest),
        "an empty code counts as omitted"
    );
}

#[test]
fn another_grant_type_is_unsupported_and_an_absent_one_is_malformed() {
    let harness = Harness::new();
    let code = harness.approve().encode();
    let request = with(&body(&code), GRANT_TYPE_FIELD, "password");
    assert_eq!(
        harness
            .exchange(&request)
            .expect("the fixture answers")
            .outcome
            .denial()
            .map(ProtocolError::code),
        Some(ErrorCode::UnsupportedGrantType)
    );

    let public_cc = with(&body(&code), GRANT_TYPE_FIELD, "client_credentials");
    assert_eq!(
        harness
            .exchange(&public_cc)
            .expect("the fixture answers")
            .outcome
            .denial()
            .map(ProtocolError::code),
        Some(ErrorCode::InvalidClient)
    );

    let request = without(&body(&code), GRANT_TYPE_FIELD);
    assert_eq!(
        harness
            .exchange(&request)
            .expect("the fixture answers")
            .outcome
            .denial()
            .map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );

    let request = without(&body(&code), CODE_FIELD);
    assert_eq!(
        harness
            .exchange(&request)
            .expect("the fixture answers")
            .outcome
            .denial()
            .map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );

    let request = without(&body(&code), CLIENT_ID_FIELD);
    assert_eq!(
        harness
            .exchange(&request)
            .expect("the fixture answers")
            .outcome
            .denial()
            .map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
}

#[test]
fn a_client_override_replaces_the_policy_lifetime() {
    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("a registered redirect");
    let mut spec = ClientSpec::interactive(
        ClientId::parse(CLIENT_ID).expect("a valid identifier"),
        redirects,
        Scope::parse("example:read").expect("a valid scope"),
        Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
    );
    spec.access_token_lifetime = Some(Lifetime::from_millis(120_000));
    let client = Client::build(spec).expect("valid client");
    let harness = Harness {
        clients: FixtureClients::new(vec![client]),
        ..Harness::new()
    };
    let code = harness.approve().encode();
    let decision = harness.exchange(&body(&code)).expect("the fixture answers");
    let response = token_of(decision).expect("the exchange succeeds");
    assert_eq!(response.expires_in(), Lifetime::from_millis(120_000));
    let (_, claims, _) = decode(response.access_token().as_str());
    assert_eq!(
        claims["exp"],
        to_numeric_date(
            Timestamp::from_millis(NOW)
                .checked_add(Lifetime::from_millis(120_000))
                .expect("in range")
        )
    );
}

#[test]
fn an_unreadable_body_and_unavailable_capabilities_are_reported() {
    let harness = Harness::new();
    let decision = harness
        .exchange("no-equals&again")
        .expect("the fixture answers");
    assert_eq!(
        decision.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
    assert!(decision.audit.is_empty());

    let code = harness.approve().encode();
    let unavailable = Harness {
        grants: FixtureGrants::unavailable(),
        ..Harness::new()
    };
    assert_eq!(
        unavailable
            .exchange(&body(&code))
            .expect_err("a fault is not a decision"),
        Fault::Unavailable(Unavailable::new("grants"))
    );

    let harness = Harness::new();
    let code = harness.approve().encode();
    let unavailable = Harness {
        signer: FixtureSigner {
            available: false,
            ..FixtureSigner::new()
        },
        ..harness
    };
    assert_eq!(
        unavailable
            .exchange(&body(&code))
            .expect_err("a fault is not a decision"),
        Fault::Unavailable(Unavailable::new("signer"))
    );

    let harness = Harness::new();
    let code = harness.approve().encode();
    let unavailable = Harness {
        clients: FixtureClients::unavailable(),
        ..harness
    };
    assert_eq!(
        unavailable
            .exchange(&body(&code))
            .expect_err("a fault is not a decision"),
        Fault::Unavailable(Unavailable::new("client_lookup"))
    );
}

#[test]
fn empty_scope_is_omitted_from_jwt_claims() {
    let harness = Harness::new();
    let details = crate::authorization_details::AuthorizationDetails::parse_json(
        r#"[{"type":"mcp_tool","actions":["read"]}]"#,
    )
    .expect("valid authorization_details");
    let consent = Consent::new(
        crate::client::ClientIdentifier::parse_protocol(CLIENT_ID).expect("a valid identifier"),
        PrincipalId::parse(PRINCIPAL).expect("a valid identifier"),
        crate::authorization_details::GrantedPermissions::from_authorization_details(details),
        Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
    );
    let token_id = TokenId::from_bytes([5u8; IDENTIFIER_LENGTH]);
    let subject = TokenSubject::Principal(consent.principal().clone());
    let input = crate::jwt::access_token_signing_input(&crate::jwt::AccessTokenClaims {
        subject: &subject,
        client_id: consent.client(),
        audience: consent.audience(),
        effective_scope: consent.scopes(),
        authorization_details: consent.authorization_details(),
        auth_time: None,
        auth_strength: None,
        token_id,
        issuer: &harness.issuer,
        key: harness.key.key_id(),
        algorithm: harness.key.algorithm(),
        issued_at: Timestamp::from_millis(NOW),
        expires_at: expires(),
        confirmation: None,
        actor_chain: None,
    })
    .expect("the claims serialize");
    let signature = Signature::from_bytes(harness.signer.key.sign(input.as_bytes()));
    let token = format!("{input}.{}", signature.to_base64url());
    let (_, claims, _) = decode(&token);
    assert!(
        claims.get("scope").is_none(),
        "empty scope must be omitted from JWT claims"
    );
}

proptest! {
    // Property invariant: across arbitrary rotation chains
    // and arbitrary replay positions, a rotated refresh token never
    // succeeds twice, and replaying any earlier token revokes the grant so
    // the current head token also fails.
    #[test]
    fn a_rotated_refresh_token_never_succeeds_twice(
        rotations in 1usize..=8,
        replay_index_seed in 0usize..16,
    ) {
        let harness = Harness::new();
        let code = harness.approve().encode();
        let initial = token_of(harness.exchange(&body(&code)).expect("exchange answers"))
            .expect("initial exchange succeeds");
        let mut history = vec![initial.refresh_token().expect("rt0").encode()];

        for step in 0..rotations {
            let current = history.last().expect("head token").clone();
            let rotated = token_of(
                harness
                    .exchange_at(
                        &refresh_body(&current, Some(CLIENT_ID), None),
                        Timestamp::from_millis(NOW + (step as i64 + 1) * 1_000),
                    )
                    .expect("rotation answers"),
            )
            .expect("head refresh token rotates");
            let next = rotated.refresh_token().expect("next refresh token").encode();
            prop_assert!(!history.contains(&next), "each rotation mints a distinct token");
            history.push(next);
        }

        // Pick any already-rotated token (strictly before the head) and replay it.
        let replay_index = replay_index_seed % rotations;
        let replayed = &history[replay_index];
        let replay_decision = harness
            .exchange(&refresh_body(replayed, Some(CLIENT_ID), None))
            .expect("replay answers");
        prop_assert_eq!(
            replay_decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidGrant)
        );
        let saw_replay = replay_decision
            .audit
            .events()
            .iter()
            .any(|event| matches!(event, AuditEvent::RefreshTokenReplayed { .. }));
        prop_assert!(saw_replay);

        // Replaying that token revoked the grant, so every token in the
        // family (including the unconsumed head) is now refused.
        for token in &history {
            let after = harness
                .exchange(&refresh_body(token, Some(CLIENT_ID), None))
                .expect("after-revocation answers");
            prop_assert_eq!(
                after.outcome.denial().map(ProtocolError::code),
                Some(ErrorCode::InvalidGrant)
            );
        }
    }

    // A token that this crate mints carries the claims that the grant
    // recorded, and a verifier that shares no code with the serializer
    // accepts the signature.
    #[test]
    fn a_minted_token_carries_the_claims_of_its_grant(
        principal in "[a-z][a-z0-9]{0,15}",
        read in "[a-z][a-z0-9]{0,15}",
        write in "[a-z][a-z0-9]{0,15}",
        issuer in "[a-z][a-z0-9]{0,15}",
    ) {
        let harness = Harness::new();
        let scope = Scope::parse(&format!("{read} {write}")).expect("a valid scope");
        let consent = Consent::new(
            crate::client::ClientIdentifier::parse_protocol(CLIENT_ID).expect("a valid identifier"),
            PrincipalId::parse(&principal).expect("a valid identifier"),
            crate::authorization_details::GrantedPermissions::from_scope(scope.clone())
                .expect("non-empty scope"),
            Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
        );
        let token_id = TokenId::from_bytes([9u8; IDENTIFIER_LENGTH]);
        let authority = format!("https://{issuer}.example");
        let issuer = Issuer::parse(&authority).expect("an https issuer");
        let subject = TokenSubject::Principal(consent.principal().clone());
        let input = crate::jwt::access_token_signing_input(&crate::jwt::AccessTokenClaims {
            subject: &subject,
            client_id: consent.client(),
            audience: consent.audience(),
            effective_scope: &scope,
            authorization_details: None,
            auth_time: None,
            auth_strength: None,
            token_id,
            issuer: &issuer,
            key: harness.key.key_id(),
            algorithm: harness.key.algorithm(),
            issued_at: Timestamp::from_millis(NOW),
            expires_at: expires(),
            confirmation: None,
            actor_chain: None,
        })
        .expect("the claims serialize");
        let signature = Signature::from_bytes(harness.signer.key.sign(input.as_bytes()));
        let token = format!("{input}.{}", signature.to_base64url());

        let (_, claims, signed) = decode(&token);
        prop_assert_eq!(claims["sub"].as_str(), Some(principal.as_str()));
        prop_assert_eq!(claims["client_id"].as_str(), Some(CLIENT_ID));
        prop_assert_eq!(claims["aud"].as_str(), Some("https://api.example.test"));
        let jti = token_id.encode();
        prop_assert_eq!(claims["jti"].as_str(), Some(jti.as_str()));
        prop_assert_eq!(claims["iss"].as_str(), Some(authority.as_str()));
        let rendered = scope.to_string();
        prop_assert_eq!(claims["scope"].as_str(), Some(rendered.as_str()));
        let sig_arr: &[u8; 64] = signature.as_bytes().try_into().unwrap();
        prop_assert!(harness.signer.public_key().verify(signed.as_bytes(), sig_arr));

        let mut changed = signed.clone().into_bytes();
        let position = changed.len() - 1;
        changed[position] = if changed[position] == b'A' { b'B' } else { b'A' };
        let changed = String::from_utf8(changed).expect("the segment stays ASCII");
        prop_assert!(!harness.signer.public_key().verify(changed.as_bytes(), sig_arr));
    }
}

#[test]
fn openid_scope_emits_verified_id_token_and_refresh_preserves_auth_time_without_nonce() {
    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("registered redirect");
    let oidc_client = Client::new(
        ClientId::parse("oidc-app").unwrap(),
        redirects,
        Scope::parse("openid profile email example:read").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );
    let mut harness = Harness::new();
    harness.clients = FixtureClients::new(vec![oidc_client]);

    // Park with nonce and live session authenticated 120s earlier.
    let auth_instant = Timestamp::from_millis(NOW - 120_000);
    let session_hash =
        crate::digest::SessionHash::from_bytes([0x44u8; crate::digest::DIGEST_LENGTH]);
    harness
        .sessions
        .insert_session(crate::session::Session::new(
            session_hash,
            PrincipalId::parse(PRINCIPAL).unwrap(),
            auth_instant,
            Timestamp::from_millis(NOW + 3_600_000),
        ));

    let entropy = Entropy::new(&harness.source);
    let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
    let begin_caps = AuthorizeCaps {
        now: Timestamp::from_millis(NOW),
        policy: &harness.policy,
        issuer: &harness.issuer,
        clients: &harness.clients,
        client_metadata: &client_metadata,
        sessions: &harness.sessions,
        par: &harness.sessions,
        entropy,
    };
    let query = format!(
        "response_type=code&client_id=oidc-app&redirect_uri={REDIRECT}\
         &scope=openid%20profile&state=s1&nonce=nonce-abc-123\
         &code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let begin_decision =
        block_on(authorize::begin(&begin_caps, &query, Some(session_hash))).unwrap();
    let prompt = begin_decision
        .outcome
        .granted()
        .and_then(AuthorizeOutcome::consent)
        .expect("resumed at consent");

    let consent_caps = ConsentCaps {
        now: Timestamp::from_millis(NOW),
        policy: &harness.policy,
        issuer: &harness.issuer,
        clients: &harness.clients,
        client_metadata: &client_metadata,
        sessions: &harness.sessions,
        grants: &harness.grants,
        entropy: Entropy::new(&harness.source),
    };
    let body_consent = format!(
        "{HANDLE_FIELD}={}&{DECISION_FIELD}=approve",
        prompt.handle().encode()
    );
    let consent_form = Form::parse(&body_consent).unwrap();
    let code = block_on(authorize::decide(&consent_caps, &consent_form))
        .unwrap()
        .outcome
        .granted()
        .and_then(ConsentOutcome::redirect)
        .unwrap()
        .code()
        .clone();

    // Exchange code -> must emit both access_token and id_token with nonce + auth_time + at_hash.
    let ex_body = format!(
        "{GRANT_TYPE_FIELD}={GRANT_TYPE_AUTHORIZATION_CODE}&{CODE_FIELD}={}\
         &{CLIENT_ID_FIELD}=oidc-app&{REDIRECT_URI_FIELD}={REDIRECT}&{CODE_VERIFIER_FIELD}={VERIFIER}",
        code.encode().as_str()
    );
    let ex_decision = harness.exchange(&ex_body).unwrap();
    assert!(
        ex_decision
            .audit
            .events()
            .iter()
            .any(|e| e.kind() == "id_token_issued")
    );
    let resp = token_of(ex_decision).unwrap();
    let id_token = resp.id_token().expect("id_token emitted for openid scope");
    let (x, y) = harness.signer.public_key().coordinates();
    let key_set = crate::key::PublicKeySet::single(
        crate::key::PublicKey::es256(harness.key.key_id().clone(), x, y).unwrap(),
    );
    let verified = crate::jwt::VerifiedIdToken::verify(
        id_token.as_str(),
        &harness.issuer,
        &crate::client::ClientIdentifier::parse_protocol("oidc-app").unwrap(),
        &key_set,
        Timestamp::from_millis(NOW),
        Some(&crate::session::Nonce::parse("nonce-abc-123").unwrap()),
        Some(resp.access_token().as_str()),
    )
    .expect("minted ID token verifies through witness struct");
    assert_eq!(verified.subject().as_str(), PRINCIPAL);
    assert_eq!(verified.auth_time(), Some(auth_instant));

    // Refresh with openid scope -> emits refreshed id_token preserving auth_time and omitting nonce.
    let rt = resp.refresh_token().unwrap().encode();
    let refresh_now = Timestamp::from_millis(NOW + 60_000);
    let refreshed = token_of(
        harness
            .exchange_at(&refresh_body(&rt, Some("oidc-app"), None), refresh_now)
            .unwrap(),
    )
    .unwrap();
    let refreshed_id = refreshed
        .id_token()
        .expect("refresh emits id_token when openid remains in scope");
    let verified_refreshed = crate::jwt::VerifiedIdToken::verify(
        refreshed_id.as_str(),
        &harness.issuer,
        &crate::client::ClientIdentifier::parse_protocol("oidc-app").unwrap(),
        &key_set,
        refresh_now,
        None,
        Some(refreshed.access_token().as_str()),
    )
    .expect("refreshed ID token verifies");
    assert_eq!(verified_refreshed.auth_time(), Some(auth_instant));
    assert_eq!(verified_refreshed.nonce(), None);

    // Refresh narrowing scope to omit `openid` -> emits NO id_token.
    let rt2 = refreshed.refresh_token().unwrap().encode();
    let narrowed = token_of(
        harness
            .exchange_at(
                &refresh_body(&rt2, Some("oidc-app"), Some("profile")),
                Timestamp::from_millis(NOW + 120_000),
            )
            .unwrap(),
    )
    .unwrap();
    assert!(
        narrowed.id_token().is_none(),
        "id_token must be omitted when refreshed scope drops openid"
    );
}

#[test]
fn token_exchange_verifies_dpop_against_trailing_slash_issuer() {
    let mut harness = Harness::with_policy(default_policy().with_dpop_require_nonce(false));
    harness.issuer = Issuer::parse("https://issuer.example/").expect("trailing-slash issuer");
    let code = harness.approve().encode();
    let dpop_key = carozo_crypto::Es256SigningKey::from_scalar([0x44_u8; 32]).unwrap();
    let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);

    let code_proof = crate::test_support::sign_es256_dpop_proof(
        &dpop_key,
        "POST",
        "https://issuer.example/oauth2/token",
        NOW / 1_000,
        "jti-tok-trailing-1",
        None,
        None,
    );
    let entropy = Entropy::new(&harness.source);
    let key_dir = FixtureKeys::unavailable();
    let trusted_issuers = FixtureTrustedIssuers::empty();
    let external_keys = FixtureExternalKeys::empty();
    let quota = FixtureQuotaLimiter::new();
    let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
    let caps = TokenCaps {
        now: Timestamp::from_millis(NOW),
        policy: &harness.policy,
        issuer: &harness.issuer,
        clients: &harness.clients,
        client_metadata: &client_metadata,
        grants: &harness.grants,
        replay: &harness.grants,
        signer: &harness.signer,
        key: &harness.key,
        federation: crate::caps::FederationCaps {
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
    let decision =
        block_on(exchange(&caps, None, Some(&code_proof), &body(&code))).expect("no fault");
    let response = token_of(decision)
        .expect("authorization_code exchange accepts canonical /oauth2/token htu");
    assert_eq!(response.token_type(), "DPoP");
    assert!(response.dpop_nonce().is_some());

    let rt = response.refresh_token().expect("refresh token").encode();
    let refresh_proof = crate::test_support::sign_es256_dpop_proof(
        &dpop_key,
        "POST",
        "https://issuer.example/oauth2/token",
        (NOW + 1_000) / 1_000,
        "jti-tok-trailing-2",
        None,
        None,
    );
    let refresh_caps = TokenCaps {
        now: Timestamp::from_millis(NOW + 1_000),
        ..caps
    };
    let refreshed = block_on(exchange(
        &refresh_caps,
        None,
        Some(&refresh_proof),
        &refresh_body(&rt, Some(CLIENT_ID), None),
    ))
    .expect("no fault");
    let refreshed_resp =
        token_of(refreshed).expect("refresh_token exchange accepts canonical /oauth2/token htu");
    assert_eq!(refreshed_resp.token_type(), "DPoP");
    assert!(refreshed_resp.dpop_nonce().is_some());
}

#[test]
fn signer_outage_leaves_authorization_code_issuance_uncommitted() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Case 1: Signer fails on the access token (first sign call).
    let harness = Harness::new();
    let code = harness.approve().encode();
    let grant_id = *harness.grants.only_grant().id();
    let unavailable = Harness {
        signer: FixtureSigner {
            available: false,
            ..FixtureSigner::new()
        },
        ..harness
    };
    let fault = unavailable
        .exchange(&body(&code))
        .expect_err("signer outage must return a fault");
    assert_eq!(fault, Fault::Unavailable(Unavailable::new("signer")));
    assert!(
        !unavailable.grants.tokens_issued(&grant_id),
        "signer outage must not commit tokens_issued = true"
    );
    assert_eq!(
        unavailable.grants.token_count(),
        0,
        "signer outage must not persist access or refresh token records"
    );

    // Case 2: Signer succeeds on the access token (first call) and fails on
    // the OpenID Connect ID token (second call).
    struct FailOnSecondSign {
        inner: FixtureSigner,
        calls: AtomicUsize,
    }
    impl Signer for FailOnSecondSign {
        fn sign(&self, key: KeyId, input: SigningInput) -> PortFuture<'_, Signature> {
            let n = self.calls.fetch_add(1, Ordering::Relaxed);
            if n == 1 {
                return Box::pin(async { Err(Unavailable::new("signer")) });
            }
            self.inner.sign(key, input)
        }
    }

    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("registered redirect");
    let oidc_client = Client::new(
        ClientId::parse("oidc-fail").unwrap(),
        redirects,
        Scope::parse("openid example:read").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );
    let mut oidc_harness = Harness::new();
    oidc_harness.clients = FixtureClients::new(vec![oidc_client]);
    let oidc_code = oidc_harness
        .approve_for("oidc-fail", "openid%20example:read")
        .encode();
    let oidc_grant_id = *oidc_harness.grants.only_grant().id();
    let failing_signer = FailOnSecondSign {
        inner: FixtureSigner::new(),
        calls: AtomicUsize::new(0),
    };
    let entropy = Entropy::new(&oidc_harness.source);
    let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
    let key_dir = FixtureKeys::unavailable();
    let trusted_issuers = FixtureTrustedIssuers::empty();
    let external_keys = FixtureExternalKeys::empty();
    let quota = FixtureQuotaLimiter::new();
    let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
    let caps = TokenCaps {
        now: Timestamp::from_millis(NOW),
        policy: &oidc_harness.policy,
        issuer: &oidc_harness.issuer,
        clients: &oidc_harness.clients,
        client_metadata: &client_metadata,
        grants: &oidc_harness.grants,
        replay: &oidc_harness.grants,
        signer: &failing_signer,
        key: &oidc_harness.key,
        federation: crate::caps::FederationCaps {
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
    let req = format!(
        "{GRANT_TYPE_FIELD}={GRANT_TYPE_AUTHORIZATION_CODE}&{CODE_FIELD}={}\
         &{CLIENT_ID_FIELD}=oidc-fail&{REDIRECT_URI_FIELD}={REDIRECT}&{CODE_VERIFIER_FIELD}={VERIFIER}",
        oidc_code.as_str()
    );
    let fault = block_on(exchange(&caps, None, None, &req))
        .expect_err("ID token signer outage must return a fault");
    assert_eq!(fault, Fault::Unavailable(Unavailable::new("signer")));
    assert_eq!(failing_signer.calls.load(Ordering::Relaxed), 2);
    assert!(
        !oidc_harness.grants.tokens_issued(&oidc_grant_id),
        "ID token signer outage must not commit tokens_issued = true"
    );
    assert_eq!(
        oidc_harness.grants.token_count(),
        0,
        "ID token signer outage must not persist token records"
    );
}

#[test]
fn rfc8707_resource_indicators_narrow_audience_across_code_and_refresh_and_reject_invalid_targets()
{
    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("registered redirect");
    let multi_aud_client = Client::new(
        ClientId::parse("multi-aud").unwrap(),
        redirects,
        Scope::parse("example:read example:write").unwrap(),
        Audience::parse(&[
            "https://api-a.example.test",
            "https://api-b.example.test",
            "https://api-c.example.test",
        ])
        .unwrap(),
    );
    let mut harness = Harness::new();
    harness.clients = FixtureClients::new(vec![multi_aud_client]);

    // Authorization request narrows to api-a and api-b.
    let query = format!(
        "response_type=code&client_id=multi-aud&redirect_uri={REDIRECT}\
         &scope=example:read&code_challenge={CHALLENGE}&code_challenge_method=S256\
         &resource=https%3A%2F%2Fapi-a.example.test&resource=https%3A%2F%2Fapi-b.example.test"
    );
    let entropy = Entropy::new(&harness.source);
    let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
    let auth_caps = AuthorizeCaps {
        now: Timestamp::from_millis(NOW),
        policy: &harness.policy,
        issuer: &harness.issuer,
        clients: &harness.clients,
        client_metadata: &client_metadata,
        sessions: &harness.sessions,
        par: &harness.sessions,
        entropy,
    };
    let auth_form = block_on(authorize::begin(&auth_caps, &query, None))
        .unwrap()
        .outcome
        .granted()
        .and_then(|o| o.form())
        .expect("parked form");
    let handle = auth_form.handle().clone();
    let req = harness.sessions.request(&handle).unwrap().awaiting_consent(
        PrincipalId::parse("demo").unwrap(),
        crate::session::AuthContext::new(
            Timestamp::from_millis(NOW),
            AuthStrength::password_only(),
        ),
    );
    let consent_handle = entropy.parked_handle().unwrap();
    assert_eq!(
        block_on(harness.sessions.park(
            consent_handle.clone(),
            req,
            Timestamp::from_millis(NOW),
            Timestamp::from_millis(NOW + 60_000),
        ))
        .unwrap(),
        Creation::Created
    );
    let consent_caps = ConsentCaps {
        now: Timestamp::from_millis(NOW),
        policy: &harness.policy,
        issuer: &harness.issuer,
        clients: &harness.clients,
        client_metadata: &client_metadata,
        sessions: &harness.sessions,
        grants: &harness.grants,
        entropy,
    };
    let consent_body = format!("handle={}&decision=approve", consent_handle.encode());
    let form = Form::parse(&consent_body).unwrap();
    let code = block_on(authorize::decide(&consent_caps, &form))
        .unwrap()
        .outcome
        .granted()
        .and_then(|o| o.redirect())
        .unwrap()
        .code()
        .clone();

    // Requesting api-c (registered on client, NOT authorized on grant) fails with invalid_target.
    let bad_target_body = format!(
        "grant_type=authorization_code&code={}&client_id=multi-aud\
         &redirect_uri={REDIRECT}&code_verifier={VERIFIER}\
         &resource=https%3A%2F%2Fapi-c.example.test",
        code.encode().as_str()
    );
    // Wait: test unknown target BEFORE redeeming valid code so code is not burned by an unregistered target.
    let unreg_target_body = format!(
        "grant_type=authorization_code&code={}&client_id=multi-aud\
         &redirect_uri={REDIRECT}&code_verifier={VERIFIER}\
         &resource=https%3A%2F%2Fevil.example.test",
        code.encode().as_str()
    );
    let unreg_res = harness.exchange(&unreg_target_body).unwrap();
    assert_eq!(
        unreg_res.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidTarget)
    );

    // Valid narrowing to api-a succeeds and mints aud = ["https://api-a.example.test"].
    let narrowed_body = format!(
        "grant_type=authorization_code&code={}&client_id=multi-aud\
         &redirect_uri={REDIRECT}&code_verifier={VERIFIER}\
         &resource=https%3A%2F%2Fapi-a.example.test",
        code.encode().as_str()
    );
    let issued = token_of(harness.exchange(&narrowed_body).unwrap()).expect("narrowed token");
    let (_, claims, _) = decode(issued.access_token().as_str());
    assert_eq!(claims["aud"].as_str(), Some("https://api-a.example.test"));

    // Refreshing for api-c (outside grant's authorized {api-a, api-b}) fails with invalid_target
    // without burning the refresh token!
    let rt = issued.refresh_token().unwrap().encode();
    let bad_refresh = format!(
        "grant_type=refresh_token&refresh_token={}&client_id=multi-aud\
         &resource=https%3A%2F%2Fapi-c.example.test",
        rt.as_str()
    );
    let bad_refresh_res = harness.exchange(&bad_refresh).unwrap();
    assert_eq!(
        bad_refresh_res.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidTarget)
    );

    // Refreshing for api-b (inside grant's authorized {api-a, api-b}) succeeds!
    let good_refresh = format!(
        "grant_type=refresh_token&refresh_token={}&client_id=multi-aud\
         &resource=https%3A%2F%2Fapi-b.example.test",
        rt.as_str()
    );
    let refreshed = token_of(harness.exchange(&good_refresh).unwrap()).expect("narrowed refresh");
    let (_, refreshed_claims, _) = decode(refreshed.access_token().as_str());
    assert_eq!(
        refreshed_claims["aud"].as_str(),
        Some("https://api-b.example.test")
    );

    // Silence unused variable warning.
    let _ = bad_target_body;
}

#[test]
fn mtls_cert_bound_tokens_quota_enforcement_and_client_suspension_work_end_to_end() {
    use crate::admin::{ClientStatusUpdateResult, set_client_status};
    use crate::caps::AdminClientStatusCaps;
    use crate::client::{ClientSecretHash, ClientSpec, ClientStatus, WorkloadGovernance};
    use crate::mtls::{CertThumbprint, CertTrust, GeneralPkiAttrs, PresentedClientCert};

    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("registered redirect");
    let mut spec = ClientSpec::interactive(
        ClientId::parse("mtls-app").unwrap(),
        redirects,
        Scope::parse("example:read").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );
    spec.auth = ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"mtls-secret"));
    spec.token_binding = crate::client::TokenBindingPolicy::MtlsCertificate;
    spec.workload_governance = WorkloadGovernance::new(None, Some(2)).expect("valid quota");
    let mtls_client = Client::build(spec).unwrap();
    let basic_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("mtls-app:mtls-secret")
    );

    let mut harness = Harness::new();
    harness.clients = FixtureClients::new(vec![mtls_client]);
    let code = harness.approve_for("mtls-app", "example:read").encode();

    let tp_a = CertThumbprint::from_bytes([0xAA; 32]);
    let tp_b = CertThumbprint::from_bytes([0xBB; 32]);
    let cert_a = PresentedClientCert::new(tp_a, CertTrust::GeneralCa(GeneralPkiAttrs::new()));
    let cert_b = PresentedClientCert::new(tp_b, CertTrust::GeneralCa(GeneralPkiAttrs::new()));

    let key_dir = FixtureKeys::unavailable();
    let trusted_issuers = FixtureTrustedIssuers::empty();
    let external_keys = FixtureExternalKeys::empty();
    let quota = FixtureQuotaLimiter::new();
    let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
    let client_metadata = crate::test_support::FixtureClientMetadata::disabled();

    let caps_a = TokenCaps {
        now: Timestamp::from_millis(NOW),
        policy: &harness.policy,
        issuer: &harness.issuer,
        clients: &harness.clients,
        client_metadata: &client_metadata,
        grants: &harness.grants,
        replay: &harness.grants,
        signer: &harness.signer,
        key: &harness.key,
        federation: crate::caps::FederationCaps {
            keys: &key_dir,
            trusted_issuers: &trusted_issuers,
            external_keys: &external_keys,
        },
        quota: &quota,
        entropy: Entropy::new(&harness.source),
        dpop_nonce_key: &nonce_key,
        dpop_origin: None,
        presented_cert: Some(&cert_a),
    };

    // 1. Exchange code with cert_a succeeds (quota 1/2) and binds cnf.x5t#S256.
    let req = format!(
        "grant_type=authorization_code&code={}\
         &redirect_uri={REDIRECT}&code_verifier={VERIFIER}",
        code.as_str()
    );
    let issued =
        token_of(block_on(exchange(&caps_a, Some(&basic_auth), None, &req)).unwrap()).unwrap();
    let (_, claims, _) = decode(issued.access_token().as_str());
    assert_eq!(
        claims["cnf"]["x5t#S256"].as_str(),
        Some(tp_a.encode().as_str())
    );

    // 2. Refreshing with wrong cert_b is refused (quota 2/2) without burning refresh token.
    let rt = issued.refresh_token().unwrap().encode();
    let caps_b = TokenCaps {
        presented_cert: Some(&cert_b),
        ..caps_a
    };
    let mismatch = block_on(exchange(
        &caps_b,
        Some(&basic_auth),
        None,
        &refresh_body(&rt, None, None),
    ))
    .unwrap();
    assert_eq!(
        mismatch.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidGrant)
    );
    assert!(
        mismatch
            .audit
            .events()
            .contains(&AuditEvent::mtls_client_auth_failed())
    );

    // 3. Third request within the 60s window hits post-auth QuotaLimiter -> RateLimited!
    let throttled = block_on(exchange(
        &caps_a,
        Some(&basic_auth),
        None,
        &refresh_body(&rt, None, None),
    ))
    .unwrap();
    let Some(TokenOutcome::RateLimited { retry_after }) = throttled.outcome.granted() else {
        panic!("expected TokenOutcome::RateLimited");
    };
    assert!(retry_after.as_millis() > 0);
    assert!(
        throttled
            .audit
            .events()
            .contains(&AuditEvent::client_rate_limited(
                &crate::client::ClientIdentifier::parse_protocol("mtls-app").unwrap()
            ))
    );

    // 4. Suspending the client via admin::set_client_status atomically revokes active grants.
    let admin_caps = AdminClientStatusCaps {
        now: Timestamp::from_millis(NOW + 120_000),
        admin: &harness.clients,
        grants: &harness.grants,
    };
    let status_decision = block_on(set_client_status(
        &admin_caps,
        ClientId::parse("mtls-app").unwrap(),
        ClientStatus::Suspended,
    ))
    .unwrap();
    assert_eq!(
        status_decision.outcome.granted(),
        Some(ClientStatusUpdateResult::Updated {
            status: ClientStatus::Suspended,
            revoked_grants: 1,
        })
    );
}

#[test]
fn rar_code_exchange_omits_empty_scope_emits_step_up_claims_and_refresh_downscopes() {
    use crate::authorization_details::{AuthorizationDetailType, AuthorizationDetails};
    use crate::client::ClientSpec;
    use crate::grant::{CodeBinding, Grant};
    use crate::mfa::AuthStrength;
    use crate::port::Grants as _;

    let mut spec = ClientSpec::interactive(
        ClientId::parse(CLIENT_ID).unwrap(),
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).unwrap(),
        Scope::parse("example:read").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );
    spec.authorization_details_types =
        vec![AuthorizationDetailType::parse("mcp_tool_call").unwrap()];
    let rar_client = Client::build(spec).unwrap();
    let mut harness = Harness::new();
    harness.clients = FixtureClients::new(vec![rar_client]);

    let initial_details = AuthorizationDetails::parse_json(
        r#"[{"type":"mcp_tool_call","locations":["https://api.example.test"],"actions":["read","write"],"server":"docs"}]"#,
    )
    .unwrap();
    let consent = Consent::new(
        crate::client::ClientIdentifier::parse_protocol(CLIENT_ID).unwrap(),
        PrincipalId::parse("demo").unwrap(),
        crate::authorization_details::GrantedPermissions::from_authorization_details(
            initial_details.clone(),
        ),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );

    let code = AuthorizationCode::parse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let auth_time = Timestamp::from_millis(NOW - 30_000);
    let grant = Grant::new(
        GrantId::new([0x51; IDENTIFIER_LENGTH]),
        consent,
        CodeHash::from_code(&code),
        CodeBinding::new(
            Challenge::parse(CHALLENGE).unwrap(),
            RegisteredRedirects::new(ClientType::Web, &[REDIRECT])
                .unwrap()
                .matches(REDIRECT)
                .unwrap(),
        ),
        Timestamp::from_millis(NOW),
        expires(),
    )
    .with_oidc(None, auth_time)
    .with_auth_strength(AuthStrength::password_and_totp());
    assert_eq!(
        block_on(harness.grants.create(grant)).unwrap(),
        Creation::Created
    );

    // 1. Exchange code -> scope omitted, authorization_details & auth_time/acr/amr present.
    let initial = token_of(harness.exchange(&body(code.encode().as_str())).unwrap()).unwrap();
    assert!(initial.scope().is_none(), "empty scope must be omitted");
    assert_eq!(initial.authorization_details(), Some(&initial_details));
    let (_, claims, _) = decode(initial.access_token().as_str());
    assert!(claims.get("scope").is_none());
    assert_eq!(
        claims["authorization_details"],
        initial_details.to_json_value()
    );
    assert_eq!(claims["auth_time"], (NOW - 30_000) / 1_000);
    assert_eq!(claims["acr"], "urn:carozo:acr:2");
    assert_eq!(claims["amr"], serde_json::json!(["pwd", "otp", "mfa"]));

    // 2. Refresh with broadened authorization_details (extra action) -> invalid_authorization_details,
    //    and does NOT burn the live refresh token!
    let rt0 = initial.refresh_token().unwrap().encode();
    let broadened = r#"[{"type":"mcp_tool_call","locations":["https://api.example.test"],"actions":["read","write","delete"],"server":"docs"}]"#;
    let broaden_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={CLIENT_ID}&authorization_details={}",
        rt0.as_str(),
        percent_encode(broadened)
    );
    let broaden_res = harness.exchange(&broaden_body).unwrap();
    assert_eq!(
        broaden_res.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidAuthorizationDetails)
    );

    // 3. Refresh with narrowed authorization_details (actions=["read"], same extension) succeeds
    //    and preserves auth_time/acr/amr.
    let narrowed_json = r#"[{"type":"mcp_tool_call","locations":["https://api.example.test"],"actions":["read"],"server":"docs"}]"#;
    let narrowed = AuthorizationDetails::parse_json(narrowed_json).unwrap();
    let narrow_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={CLIENT_ID}&authorization_details={}",
        rt0.as_str(),
        percent_encode(narrowed_json)
    );
    let refreshed = token_of(harness.exchange(&narrow_body).unwrap()).unwrap();
    assert!(refreshed.scope().is_none());
    assert_eq!(refreshed.authorization_details(), Some(&narrowed));
    let (_, r_claims, _) = decode(refreshed.access_token().as_str());
    assert_eq!(r_claims["authorization_details"], narrowed.to_json_value());
    assert_eq!(r_claims["auth_time"], (NOW - 30_000) / 1_000);
    assert_eq!(r_claims["acr"], "urn:carozo:acr:2");
    assert_eq!(r_claims["amr"], serde_json::json!(["pwd", "otp", "mfa"]));
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            use core::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[test]
fn refresh_token_signer_outage_preserves_live_token_and_retry_succeeds() {
    use crate::entropy::AUTHORIZATION_CODE_LENGTH;
    use crate::grant::Grant;
    use crate::port::Grants as _;

    let mut spec = ClientSpec::interactive(
        ClientId::parse(CLIENT_ID).unwrap(),
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).unwrap(),
        Scope::parse("openid example:read").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );
    spec.allowed_grants = AllowedGrants::default_interactive();
    let client = Client::build(spec).unwrap();
    let mut harness = Harness::new();
    harness.clients = FixtureClients::new(vec![client]);
    let code = AuthorizationCode::new([7u8; AUTHORIZATION_CODE_LENGTH]);
    let grant = Grant::new(
        GrantId::new([1u8; IDENTIFIER_LENGTH]),
        Consent::new(
            crate::client::ClientIdentifier::from(ClientId::parse(CLIENT_ID).unwrap()),
            PrincipalId::parse(PRINCIPAL).unwrap(),
            crate::authorization_details::GrantedPermissions::from_scope(
                Scope::parse("openid example:read").unwrap(),
            )
            .unwrap(),
            Audience::parse(&["https://api.example.test"]).unwrap(),
        ),
        CodeHash::from_code(&code),
        crate::grant::CodeBinding::new(
            Challenge::parse(CHALLENGE).unwrap(),
            RegisteredRedirects::new(ClientType::Web, &[REDIRECT])
                .unwrap()
                .matches(REDIRECT)
                .unwrap(),
        ),
        Timestamp::from_millis(NOW),
        expires(),
    );
    assert_eq!(
        block_on(harness.grants.create(grant)).unwrap(),
        Creation::Created
    );

    let initial = token_of(harness.exchange(&body(code.encode().as_str())).unwrap()).unwrap();
    let rt0 = initial.refresh_token().unwrap().encode();
    let refresh_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={CLIENT_ID}",
        rt0.as_str()
    );

    // Simulate transient Signer outage during refresh: must return
    // Fault::Unavailable("signer") WITHOUT rotating or burning `rt0`.
    harness.signer.available = false;
    let fault = harness
        .exchange(&refresh_body)
        .expect_err("signer outage must fault");
    assert_eq!(fault, Fault::unavailable("signer"));

    // After Signer recovers, retrying with the SAME `rt0` succeeds cleanly
    // and returns both a fresh access token and a refreshed ID token.
    harness.signer.available = true;
    let refreshed = token_of(
        harness
            .exchange(&refresh_body)
            .expect("retry after signer recovery must succeed"),
    )
    .expect("refresh must not trigger replay revocation");
    assert!(refreshed.refresh_token().is_some());
    assert!(refreshed.id_token().is_some());
}

#[test]
fn mtls_dpop_origin_and_expired_client_certificate_enforcement() {
    use crate::caps::FederationCaps;
    use crate::mtls::{
        CertThumbprint, CertTrust, GeneralPkiAttrs, PresentedClientCert, TlsClientAuthSubject,
    };

    let cert_thumb = CertThumbprint::from_bytes([0x6A; 32]);
    let mtls_alias = Issuer::parse("https://mtls.issuer.example").unwrap();
    let issuer = Issuer::parse("https://issuer.example").unwrap();
    let policy = default_policy().with_dpop_require_nonce(true);

    // 1. tls_client_auth + DPoP client on mtls_endpoint_aliases uses
    //    `dpop_origin` for `htu` matching while keeping canonical `issuer`
    //    for token `iss` and `DPoP-Nonce` domain separation.
    let mut tls_dpop_spec = ClientSpec::service(
        ClientId::parse("mtls-dpop-svc").unwrap(),
        Scope::parse("example:read").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
        ClientAuth::TlsClientAuth(TlsClientAuthSubject::san_dns("svc.internal").unwrap()),
    );
    tls_dpop_spec.allowed_grants = AllowedGrants::client_credentials_only();
    tls_dpop_spec.token_binding = crate::client::TokenBindingPolicy::Dpop;
    let tls_dpop_client = Client::build(tls_dpop_spec).unwrap();

    // 2. Certificate-bound client rejects an expired PresentedClientCert.
    let mut cert_bound_spec = ClientSpec::service(
        ClientId::parse("cert-bound-svc").unwrap(),
        Scope::parse("example:read").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
        ClientAuth::TlsClientAuth(TlsClientAuthSubject::san_dns("svc.internal").unwrap()),
    );
    cert_bound_spec.allowed_grants = AllowedGrants::client_credentials_only();
    cert_bound_spec.token_binding = crate::client::TokenBindingPolicy::MtlsCertificate;
    let cert_bound_client = Client::build(cert_bound_spec).unwrap();

    let clients = FixtureClients::new(vec![tls_dpop_client, cert_bound_client]);
    let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
    let grants = FixtureGrants::new();
    let signer = FixtureSigner::new();
    let key_dir = FixtureKeys::published(crate::key::PublicKeySet::single(
        crate::key::PublicKey::es256(
            KeyId::parse(KEY).unwrap(),
            signer.key.public_key().coordinates().0,
            signer.key.public_key().coordinates().1,
        )
        .unwrap(),
    ));
    let trusted_issuers = FixtureTrustedIssuers::empty();
    let external_keys = FixtureExternalKeys::empty();
    let quota = FixtureQuotaLimiter::new();
    let source = SequenceSource::default();
    let nonce_key = DpopNonceKey::from_bytes([0x55; 32]);
    let active_key =
        crate::key::ActiveSigningKey::new(KeyId::parse(KEY).unwrap(), crate::key::Algorithm::Es256);

    let pki = GeneralPkiAttrs::new().with_san_dns(vec![String::from("svc.internal")]);
    let live_cert = PresentedClientCert::new(cert_thumb, CertTrust::GeneralCa(pki.clone()))
        .with_not_after(Some(Timestamp::from_millis(NOW + 60_000)));
    let expired_cert = PresentedClientCert::new(cert_thumb, CertTrust::GeneralCa(pki))
        .with_not_after(Some(Timestamp::from_millis(NOW)));

    let caps_mtls_alias = TokenCaps {
        now: Timestamp::from_millis(NOW),
        policy: &policy,
        issuer: &issuer,
        clients: &clients,
        client_metadata: &client_metadata,
        grants: &grants,
        replay: &grants,
        signer: &signer,
        key: &active_key,
        federation: FederationCaps {
            keys: &key_dir,
            trusted_issuers: &trusted_issuers,
            external_keys: &external_keys,
        },
        quota: &quota,
        entropy: Entropy::new(&source),
        dpop_nonce_key: &nonce_key,
        dpop_origin: Some(&mtls_alias),
        presented_cert: Some(&live_cert),
    };

    let dpop_key = carozo_crypto::Es256SigningKey::from_scalar([0x77; 32]).unwrap();
    let dpop_no_nonce = crate::test_support::sign_es256_dpop_proof(
        &dpop_key,
        "POST",
        "https://mtls.issuer.example/oauth2/token",
        NOW / 1_000,
        "mtls-alias-jti-1",
        None,
        None,
    );
    let cc_body = "grant_type=client_credentials&client_id=mtls-dpop-svc&scope=example:read";
    let challenge = block_on(exchange(
        &caps_mtls_alias,
        None,
        Some(&dpop_no_nonce),
        cc_body,
    ))
    .unwrap();
    let nonce = match challenge.outcome.granted() {
        Some(TokenOutcome::UseDpopNonce(nonce)) => nonce,
        other => panic!("expected UseDpopNonce challenge, got {other:?}"),
    };

    let dpop_with_nonce = crate::test_support::sign_es256_dpop_proof(
        &dpop_key,
        "POST",
        "https://mtls.issuer.example/oauth2/token",
        NOW / 1_000,
        "mtls-alias-jti-2",
        Some(nonce.as_str()),
        None,
    );
    let issued = block_on(exchange(
        &caps_mtls_alias,
        None,
        Some(&dpop_with_nonce),
        cc_body,
    ))
    .unwrap()
    .outcome
    .granted()
    .and_then(TokenOutcome::into_issued)
    .expect("DPoP on mtls alias origin must succeed");
    assert_eq!(issued.token_type(), TOKEN_TYPE_DPOP);
    let (_, claims, _) = decode(issued.access_token().as_str());
    assert_eq!(claims["iss"], issuer.as_str());

    // Presenting an expired certificate fails closed on tls_client_auth.
    let caps_expired_cert = TokenCaps {
        presented_cert: Some(&expired_cert),
        ..caps_mtls_alias
    };
    let expired_body = "grant_type=client_credentials&client_id=cert-bound-svc&scope=example:read";
    let denied = block_on(exchange(&caps_expired_cert, None, None, expired_body)).unwrap();
    assert_eq!(
        denied.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidClient)
    );
}

#[test]
fn authorization_code_exchange_enforces_rar_downscoping_and_rejects_unconsented_or_broadened_details()
 {
    use crate::authorization_details::{
        AuthorizationDetailType, AuthorizationDetails, GrantedPermissions,
    };
    use crate::client::ClientSpec;
    use crate::grant::{CodeBinding, Consent, Grant, GrantId};
    use crate::port::Grants as _;

    fn form_encode(raw: &str) -> String {
        let mut out = String::new();
        for b in raw.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(char::from(b));
            } else {
                use core::fmt::Write as _;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
        out
    }

    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("registered redirect");
    let mut spec = ClientSpec::interactive(
        ClientId::parse("rar-code-app").unwrap(),
        redirects.clone(),
        Scope::parse("mcp:read").unwrap(),
        Audience::parse(&["https://mcp-a.example.test", "https://mcp-b.example.test"]).unwrap(),
    );
    spec.authorization_details_types = vec![AuthorizationDetailType::parse("mcp_tool").unwrap()];
    let rar_client = Client::build(spec).unwrap();

    let mut harness = Harness::new();
    harness.clients = FixtureClients::new(vec![rar_client]);

    let granted_rar = AuthorizationDetails::parse_json(
        r#"[{"type":"mcp_tool","locations":["https://mcp-a.example.test","https://mcp-b.example.test"],"actions":["read","write"]}]"#,
    )
    .unwrap();
    let narrowed_rar = AuthorizationDetails::parse_json(
        r#"[{"type":"mcp_tool","locations":["https://mcp-a.example.test"],"actions":["read"]}]"#,
    )
    .unwrap();
    let broadened_rar = AuthorizationDetails::parse_json(
        r#"[{"type":"mcp_tool","locations":["https://mcp-a.example.test"],"actions":["delete"]}]"#,
    )
    .unwrap();

    let park_code = |harness: &Harness,
                     tag: u8,
                     details: Option<AuthorizationDetails>|
     -> crate::entropy::AuthorizationCode {
        let code = crate::entropy::AuthorizationCode::new([tag; 32]);
        let permissions =
            GrantedPermissions::try_new(Scope::parse("mcp:read").unwrap(), details).unwrap();
        let consent = Consent::new(
            crate::client::ClientIdentifier::parse_protocol("rar-code-app").unwrap(),
            PrincipalId::parse(PRINCIPAL).unwrap(),
            permissions,
            Audience::parse(&["https://mcp-a.example.test", "https://mcp-b.example.test"]).unwrap(),
        );
        let binding = CodeBinding::new(
            Challenge::from_verifier(&CodeVerifier::parse(VERIFIER).unwrap()),
            redirects.matches(REDIRECT).unwrap(),
        );
        let grant = Grant::new(
            GrantId::new([tag; 16]),
            consent,
            crate::digest::CodeHash::from_code(&code),
            binding,
            Timestamp::from_millis(NOW),
            Timestamp::from_millis(NOW + 60_000),
        );
        assert_eq!(
            block_on(harness.grants.create(grant)).unwrap(),
            Creation::Created
        );
        code
    };

    // 1. Malformed authorization_details fails BEFORE redeeming the code, so
    //    retrying with valid narrowed authorization_details still succeeds!
    let code_ok = park_code(&harness, 0xA1, Some(granted_rar.clone())).encode();
    let malformed_body = format!(
        "grant_type=authorization_code&client_id=rar-code-app&code={}\
         &redirect_uri={REDIRECT}&code_verifier={VERIFIER}&authorization_details=%7Bnot-json",
        code_ok.as_str()
    );
    let malformed_res = harness.exchange(&malformed_body).unwrap();
    assert_eq!(
        malformed_res.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidAuthorizationDetails)
    );

    let narrowed_body = format!(
        "grant_type=authorization_code&client_id=rar-code-app&code={}\
         &redirect_uri={REDIRECT}&code_verifier={VERIFIER}&resource={}&authorization_details={}",
        code_ok.as_str(),
        form_encode("https://mcp-a.example.test"),
        form_encode(&narrowed_rar.to_json_string())
    );
    let issued = token_of(harness.exchange(&narrowed_body).unwrap())
        .expect("narrowed RAR on authorization_code exchange must succeed");
    assert_eq!(issued.authorization_details(), Some(&narrowed_rar));
    let (_, claims, _) = decode(issued.access_token().as_str());
    assert_eq!(
        claims["authorization_details"],
        narrowed_rar.to_json_value()
    );

    // 2. Requesting authorization_details on a grant that consented to none fails closed.
    let code_no_rar = park_code(&harness, 0xA2, None).encode();
    let unconsented_body = format!(
        "grant_type=authorization_code&client_id=rar-code-app&code={}\
         &redirect_uri={REDIRECT}&code_verifier={VERIFIER}&authorization_details={}",
        code_no_rar.as_str(),
        form_encode(&narrowed_rar.to_json_string())
    );
    let unconsented_res = harness.exchange(&unconsented_body).unwrap();
    assert_eq!(
        unconsented_res.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidAuthorizationDetails)
    );

    // 3. Broadening actions beyond granted RAR fails closed.
    let code_broad = park_code(&harness, 0xA3, Some(granted_rar.clone())).encode();
    let broadened_body = format!(
        "grant_type=authorization_code&client_id=rar-code-app&code={}\
         &redirect_uri={REDIRECT}&code_verifier={VERIFIER}&authorization_details={}",
        code_broad.as_str(),
        form_encode(&broadened_rar.to_json_string())
    );
    let broadened_res = harness.exchange(&broadened_body).unwrap();
    assert_eq!(
        broadened_res.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidAuthorizationDetails)
    );

    // 4. Requesting a RAR location outside the narrowed `resource` fails closed.
    let code_loc = park_code(&harness, 0xA4, Some(granted_rar)).encode();
    let bad_loc_body = format!(
        "grant_type=authorization_code&client_id=rar-code-app&code={}\
         &redirect_uri={REDIRECT}&code_verifier={VERIFIER}&resource={}&authorization_details={}",
        code_loc.as_str(),
        form_encode("https://mcp-b.example.test"),
        form_encode(&narrowed_rar.to_json_string())
    );
    let bad_loc_res = harness.exchange(&bad_loc_body).unwrap();
    assert_eq!(
        bad_loc_res.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidAuthorizationDetails)
    );
}
