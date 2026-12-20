//! Shared lazy-future deferral conformance suite across all mutating ports.

use carozo::{
    Acr, AdmissionRequest, AttemptLimiter, Attempts, Audience, AuthStrength, Challenge,
    ChallengeStore, Client, ClientAdmin, ClientAuth, ClientId, ClientIdentifier, ClientLookup,
    ClientMetadataResolution, ClientMetadataResolver, ClientMetadataUrl, ClientPublicKeySet,
    ClientSpec, ClientStatus, ClientTokenGrant, Creation, CredentialVerifier, DIGEST_LENGTH,
    Deletion, ExternalAlgorithm, ExternalAllowedGrants, ExternalIssuerUrl, ExternalKeySource,
    ExternalReplayPolicy, Grants, HttpsEndpointUrl, Issuance, IssuedRefreshToken, IssuedTokens,
    Lifetime, ParLookup, ParStore, ParkedSignInStatus, PasskeyCredential, PasskeyCredentialId,
    PasskeyPublicKey, PasskeyStore, PendingChallenge, Principal, PrincipalAdmin, PrincipalId,
    PrincipalLookup, PrincipalName, PushedAuthorization, QuotaLimiter, QuotaOutcome, Recognized,
    RecoveryCodeHash, Redemption, Redirect, ReplayJtiKind, ReplayOutcome, ReplayStore, Retrieved,
    RotationRequest, Scope, Sessions, SignCountOutcome, SubjectMatchRule, Timestamp, TokenLookup,
    TotpFactor, TotpHash, TotpSecret, TotpStepOutcome, TotpStore, TotpStoreOutcome, TrustedIssuer,
    TrustedIssuerAdmin, TrustedIssuerId, TrustedIssuerSpec, TrustedIssuers, WebAuthnChallenge,
};
use carozo_crypto::Ed25519SigningKey;

use super::helpers::{
    MAX_LIMIT, REDIRECT, at, audience, challenge_id, client_id, client_identifier, code,
    deterministic_grant_id, deterministic_handle, digest, es256_public_key, grant, par_handle_hash,
    parked_request, permissions, principal_id, replay_jti_hash, require_send, token_hash,
};

/// Borrowed port references checked by [`assert_lazy_future_conformance`].
///
/// # Security Invariant
///
/// Holds shared references to every split mutating port and its read-only
/// observation companion so callers cannot transpose port arguments when
/// validating lazy-future deferral.
#[derive(Clone, Copy)]
pub struct LazyFuturePorts<'a> {
    /// Read-only client lookup used to observe client mutations.
    pub client_lookup: &'a dyn ClientLookup,
    /// Administrative client mutation port.
    pub client_admin: &'a dyn ClientAdmin,
    /// Read-only principal lookup used to observe principal mutations.
    pub principal_lookup: &'a dyn PrincipalLookup,
    /// Administrative principal mutation port.
    pub principal_admin: &'a dyn PrincipalAdmin,
    /// TOTP factor and recovery-code mutation port.
    pub totp: &'a dyn TotpStore,
    /// Passkey credential mutation port.
    pub passkeys: &'a dyn PasskeyStore,
    /// Parked request and authenticated session mutation port.
    pub sessions: &'a dyn Sessions,
    /// Ceremony challenge mutation port.
    pub challenges: &'a dyn ChallengeStore,
    /// Pushed authorization request mutation port.
    pub par: &'a dyn ParStore,
    /// Grant and token-family mutation port.
    pub grants: &'a dyn Grants,
    /// Single-use `jti` replay-tracking mutation port.
    pub replay: &'a dyn ReplayStore,
    /// Sign-in attempt-limiter mutation port.
    pub limiter: &'a dyn AttemptLimiter,
    /// Read-only external trusted issuer lookup used to observe mutations.
    pub trusted_issuer_lookup: &'a dyn TrustedIssuers,
    /// Administrative external trusted issuer mutation port.
    pub trusted_issuer_admin: &'a dyn TrustedIssuerAdmin,
    /// Post-authentication client token issuance quota mutation port.
    pub quota: &'a dyn QuotaLimiter,
}

/// Asserts that mutating port methods across every split mutating port defer
/// side effects until their returned futures are polled.
///
/// This suite constructs and immediately drops unpolled futures for
/// [`ClientAdmin`], [`PrincipalAdmin`], [`TotpStore`], [`PasskeyStore`],
/// [`Sessions`], [`ChallengeStore`], [`ParStore`], [`Grants`], [`ReplayStore`],
/// and [`AttemptLimiter`], then asserts that storage remains unchanged until a
/// caller polls a future.
///
/// # Security Invariant
///
/// Rust futures are lazy, so an adapter that mutates storage before returning
/// its [`PortFuture`](carozo::PortFuture) commits state even when a caller
/// drops the future before polling due to timeout, cancellation, or
/// short-circuiting. Every checked adapter must commit mutations only when
/// polled.
///
/// # Panics
///
/// Panics when `limit` is zero or exceeds `MAX_LIMIT` (64), when any adapter
/// reports a fault, or when an unpolled mutating future commits a visible side
/// effect.
pub async fn assert_lazy_future_conformance(
    ports: LazyFuturePorts<'_>,
    limit: u32,
    now: Timestamp,
) {
    assert!(
        (1..=MAX_LIMIT).contains(&limit),
        "the suite requires a limit between 1 and {MAX_LIMIT}"
    );
    client_admin_lazy_future(
        ports.client_lookup,
        ports.client_admin,
        "lazy-future-conformance-client",
        now,
    )
    .await;
    principals_lazy_future(
        ports.principal_lookup,
        ports.totp,
        ports.passkeys,
        ports.principal_admin,
        "lazy-future-conformance-principal",
        "lazy-future-conformance-principal",
        now,
    )
    .await;
    sessions_lazy_future(ports.sessions, now, 0xe5).await;
    challenge_store_lazy_future(ports.challenges, now, 0xe8).await;
    par_store_lazy_future(ports.par, now, 0xe9).await;
    grants_lazy_future(ports.grants, 0xe6).await;
    replay_store_lazy_future(ports.replay, now, 0xea).await;
    let lazy_name = PrincipalName::parse("lazy-future-conformance-limiter")
        .expect("lazy conformance principal name parses");
    attempt_limiter_lazy_future(ports.limiter, &lazy_name, limit, now).await;
    trusted_issuers_lazy_future(
        ports.trusted_issuer_lookup,
        ports.trusted_issuer_admin,
        "lazy-future-conformance-issuer",
        now,
    )
    .await;
    quota_limiter_lazy_future(ports.quota, "lazy-future-conformance-quota", now).await;
}

/// Verifies that unpolled [`ClientAdmin::register`],
/// [`ClientAdmin::update_client_jwks`], and [`ClientAdmin::delete`] futures
/// commit no side effects before polling.
pub(super) async fn client_admin_lazy_future(
    lookup: &dyn ClientLookup,
    admin: &dyn ClientAdmin,
    raw_id: &str,
    now: Timestamp,
) {
    let lazy_id = ClientId::parse(raw_id).expect("valid lazy client id");
    let initial_jwks = ClientPublicKeySet::new(vec![es256_public_key("lazy-es256-v1", 0x55)])
        .expect("valid initial JWKS");
    let replacement_jwks = ClientPublicKeySet::new(vec![es256_public_key("lazy-es256-v2", 0x56)])
        .expect("valid replacement JWKS");
    let lazy_client = Client::build(ClientSpec::service(
        lazy_id.clone(),
        Scope::parse("lazy:read").expect("valid scope"),
        Audience::parse_single("https://api.example.test").expect("valid audience"),
        ClientAuth::PrivateKeyJwt(initial_jwks),
    ))
    .expect("valid lazy service client");

    let unpolled_register = require_send(admin.register(lazy_client.clone(), now));
    drop(unpolled_register);

    let unpolled_put = require_send(admin.put(lazy_client.clone(), now));
    drop(unpolled_put);

    assert!(
        require_send(lookup.find(lazy_id.clone()))
            .await
            .expect("find answers without a fault")
            .is_none(),
        "dropping unpolled ClientAdmin::register or ClientAdmin::put futures must not persist the client"
    );

    assert_eq!(
        require_send(admin.register(lazy_client.clone(), now))
            .await
            .expect("polled register answers without a fault"),
        Creation::Created,
        "polling ClientAdmin::register after dropping an unpolled future must create the client"
    );

    let unpolled_update = require_send(admin.update_client_jwks(lazy_id.clone(), replacement_jwks));
    drop(unpolled_update);

    assert_eq!(
        require_send(lookup.find(lazy_id.clone()))
            .await
            .expect("find answers without a fault"),
        Some(lazy_client.clone()),
        "dropping an unpolled ClientAdmin::update_client_jwks future must not mutate the client"
    );

    let unpolled_status =
        require_send(admin.set_status(lazy_id.clone(), ClientStatus::Suspended, now));
    drop(unpolled_status);

    assert_eq!(
        require_send(lookup.find(lazy_id.clone()))
            .await
            .expect("find answers without a fault"),
        Some(lazy_client.clone()),
        "dropping an unpolled ClientAdmin::set_status future must not suspend the client"
    );

    let unpolled_delete = require_send(admin.delete(lazy_id.clone()));
    drop(unpolled_delete);

    assert_eq!(
        require_send(lookup.find(lazy_id.clone()))
            .await
            .expect("find answers without a fault"),
        Some(lazy_client),
        "dropping an unpolled ClientAdmin::delete future must not remove the client"
    );

    assert_eq!(
        require_send(admin.delete(lazy_id))
            .await
            .expect("cleanup delete answers without a fault"),
        Deletion::Deleted
    );
}

/// Verifies that unpolled [`PrincipalAdmin`], [`TotpStore`], and
/// [`PasskeyStore`] mutating futures commit no side effects before polling.
pub(super) async fn principals_lazy_future(
    lookup: &dyn PrincipalLookup,
    totp: &dyn TotpStore,
    passkeys: &dyn PasskeyStore,
    admin: &dyn PrincipalAdmin,
    raw_id: &str,
    raw_name: &str,
    now: Timestamp,
) {
    let lazy_id = PrincipalId::parse(raw_id).expect("valid lazy principal id");
    let lazy_name = PrincipalName::parse(raw_name).expect("valid lazy principal name");
    let lazy_principal = Principal::new(lazy_id.clone(), lazy_name.clone());
    let lazy_verifier =
        CredentialVerifier::parse("$argon2id$lazy-conformance").expect("valid verifier");

    let unpolled_register =
        require_send(admin.register(lazy_principal.clone(), lazy_verifier.clone(), now));
    drop(unpolled_register);

    let unpolled_put =
        require_send(admin.put(lazy_principal.clone(), Some(lazy_verifier.clone()), now));
    drop(unpolled_put);

    assert!(
        require_send(lookup.find(lazy_id.clone()))
            .await
            .expect("find answers without a fault")
            .is_none(),
        "dropping unpolled PrincipalAdmin::register or PrincipalAdmin::put futures must not persist the principal"
    );
    assert!(
        require_send(lookup.resolve(lazy_name.clone()))
            .await
            .expect("resolve answers without a fault")
            .is_none(),
        "dropping an unpolled PrincipalAdmin::register future must not index the name"
    );

    assert_eq!(
        require_send(admin.register(lazy_principal.clone(), lazy_verifier, now))
            .await
            .expect("polled register answers without a fault"),
        Creation::Created
    );

    // TotpStore lazy-future checks.
    let secret = TotpSecret::from_bytes(vec![0x6b_u8; 32]).expect("valid TOTP secret");
    let factor = TotpFactor::new(TotpHash::Sha256, secret, None, now);
    let recovery = RecoveryCodeHash::from_bytes([0x6c_u8; DIGEST_LENGTH]);

    let unpolled_set_totp =
        require_send(totp.set_totp(lazy_id.clone(), factor.clone(), vec![recovery]));
    drop(unpolled_set_totp);
    assert!(
        require_send(totp.totp_summary(lazy_id.clone()))
            .await
            .expect("totp_summary answers without a fault")
            .is_none(),
        "dropping an unpolled TotpStore::set_totp future must not enroll TOTP"
    );

    assert_eq!(
        require_send(totp.set_totp(lazy_id.clone(), factor, vec![recovery]))
            .await
            .expect("polled set_totp answers without a fault"),
        TotpStoreOutcome::Stored
    );

    let unpolled_step = require_send(totp.consume_totp_step(lazy_id.clone(), 50));
    drop(unpolled_step);
    assert_eq!(
        require_send(totp.consume_totp_step(lazy_id.clone(), 50))
            .await
            .expect("polled consume_totp_step answers without a fault"),
        TotpStepOutcome::Accepted,
        "dropping an unpolled TotpStore::consume_totp_step future must not advance the step"
    );

    let unpolled_recovery = require_send(totp.consume_recovery_code(lazy_id.clone(), recovery));
    drop(unpolled_recovery);
    assert!(
        require_send(totp.has_recovery_code(lazy_id.clone(), recovery))
            .await
            .expect("has_recovery_code answers without a fault"),
        "dropping an unpolled TotpStore::consume_recovery_code future must not consume the code"
    );

    let unpolled_delete_totp = require_send(totp.delete_totp(lazy_id.clone()));
    drop(unpolled_delete_totp);
    assert!(
        require_send(totp.totp_summary(lazy_id.clone()))
            .await
            .expect("totp_summary answers without a fault")
            .is_some(),
        "dropping an unpolled TotpStore::delete_totp future must not remove the factor"
    );

    // PasskeyStore lazy-future checks.
    let ed_signing = Ed25519SigningKey::from_seed([0x6d_u8; 32]);
    let ed_pub = PasskeyPublicKey::ed25519(ed_signing.public_key().as_bytes())
        .expect("valid Ed25519 passkey key");
    let cred_id = PasskeyCredentialId::from_bytes(format!("lazy-passkey-{raw_id}").into_bytes())
        .expect("valid credential id");
    let cred = PasskeyCredential::new(
        cred_id.clone(),
        lazy_id.clone(),
        ed_pub,
        1,
        now,
        None,
        "Lazy Passkey",
    )
    .expect("valid passkey");

    let unpolled_reg_pk = require_send(passkeys.register_passkey(cred.clone()));
    drop(unpolled_reg_pk);
    assert!(
        require_send(passkeys.find_passkey(cred_id.clone()))
            .await
            .expect("find_passkey answers without a fault")
            .is_none(),
        "dropping an unpolled PasskeyStore::register_passkey future must not store the passkey"
    );

    assert_eq!(
        require_send(passkeys.register_passkey(cred))
            .await
            .expect("polled register_passkey answers without a fault"),
        Creation::Created
    );

    let unpolled_sign_count =
        require_send(passkeys.update_passkey_sign_count(cred_id.clone(), 2, at(now, 1_000)));
    drop(unpolled_sign_count);
    assert_eq!(
        require_send(passkeys.update_passkey_sign_count(cred_id.clone(), 2, at(now, 1_000)))
            .await
            .expect("polled update_passkey_sign_count answers without a fault"),
        SignCountOutcome::Updated,
        "dropping an unpolled PasskeyStore::update_passkey_sign_count future must not advance the counter"
    );

    let unpolled_del_pk = require_send(passkeys.delete_passkey(lazy_id.clone(), cred_id.clone()));
    drop(unpolled_del_pk);
    assert!(
        require_send(passkeys.find_passkey(cred_id))
            .await
            .expect("find_passkey answers without a fault")
            .is_some(),
        "dropping an unpolled PasskeyStore::delete_passkey future must not remove the passkey"
    );

    // PrincipalAdmin::delete lazy-future check and cleanup.
    let unpolled_delete = require_send(admin.delete(lazy_id.clone()));
    drop(unpolled_delete);

    assert_eq!(
        require_send(lookup.find(lazy_id.clone()))
            .await
            .expect("find answers without a fault"),
        Some(lazy_principal),
        "dropping an unpolled PrincipalAdmin::delete future must not remove the principal"
    );

    assert_eq!(
        require_send(admin.delete(lazy_id))
            .await
            .expect("cleanup delete answers without a fault"),
        Deletion::Deleted
    );
}

/// Verifies that unpolled [`Sessions::park`],
/// [`Sessions::parked_sign_in_requirements`], [`Sessions::admit`] (including
/// [`Retrieved::InsufficientAcr`]), [`Sessions::consume`], [`Sessions::touch`],
/// [`Sessions::destroy`], and [`Sessions::destroy_by_principal`] futures commit
/// no side effects before polling.
pub(super) async fn sessions_lazy_future(store: &dyn Sessions, now: Timestamp, tag: u8) {
    let handle = deterministic_handle(tag, 1);
    let next_handle = deterministic_handle(tag, 2);
    let step_up_handle = deterministic_handle(tag, 3);
    let step_up_next = deterministic_handle(tag, 4);
    let session = digest(tag, 1);
    let step_up_session = digest(tag, 2);
    let expires_at = at(now, 60_000);
    let extended_at = at(now, 120_000);
    let request = parked_request();

    let unpolled_park = require_send(store.park(handle.clone(), request.clone(), now, expires_at));
    drop(unpolled_park);

    assert_eq!(
        require_send(store.parked_sign_in_requirements(handle.clone(), now))
            .await
            .expect("parked_sign_in_requirements answers without a fault"),
        ParkedSignInStatus::Absent,
        "dropping an unpolled Sessions::park future must leave parked_sign_in_requirements Absent"
    );
    assert_eq!(
        require_send(store.consume(handle.clone(), now))
            .await
            .expect("consume answers without a fault"),
        Retrieved::Unknown,
        "dropping an unpolled Sessions::park future must not persist the parked request"
    );

    assert_eq!(
        require_send(store.park(handle.clone(), request.clone(), now, expires_at))
            .await
            .expect("polled park answers without a fault"),
        Creation::Created
    );

    let unpolled_requirements =
        require_send(store.parked_sign_in_requirements(handle.clone(), now));
    drop(unpolled_requirements);
    assert_eq!(
        require_send(store.parked_sign_in_requirements(handle.clone(), now))
            .await
            .expect("polled parked_sign_in_requirements answers without a fault"),
        ParkedSignInStatus::Awaiting { required_acr: None },
        "dropping an unpolled Sessions::parked_sign_in_requirements future must leave the handle intact"
    );

    let unpolled_admit = require_send(store.admit(AdmissionRequest {
        handle: handle.clone(),
        session,
        principal: principal_id(),
        auth_strength: AuthStrength::password_only(),
        next_handle: next_handle.clone(),
        now,
        session_expires_at: expires_at,
        parked_expires_at: expires_at,
    }));
    drop(unpolled_admit);

    assert_eq!(
        require_send(store.parked_sign_in_requirements(handle.clone(), now))
            .await
            .expect("parked_sign_in_requirements answers without a fault"),
        ParkedSignInStatus::Awaiting { required_acr: None },
        "dropping an unpolled Sessions::admit future must leave the sign-in handle intact"
    );
    assert_eq!(
        require_send(store.lookup(session, now))
            .await
            .expect("lookup answers without a fault"),
        Recognized::Unknown,
        "dropping an unpolled Sessions::admit future must not create a session"
    );

    // Unpolled Sessions::admit that would return InsufficientAcr must not
    // consume the step-up parked handle until polled.
    let step_up_request = parked_request().with_required_acr(Some(Acr::Level2));
    assert_eq!(
        require_send(store.park(
            step_up_handle.clone(),
            step_up_request.clone(),
            now,
            expires_at,
        ))
        .await
        .expect("polled step-up park answers without a fault"),
        Creation::Created
    );
    let unpolled_insufficient_admit = require_send(store.admit(AdmissionRequest {
        handle: step_up_handle.clone(),
        session: step_up_session,
        principal: principal_id(),
        auth_strength: AuthStrength::password_only(),
        next_handle: step_up_next.clone(),
        now,
        session_expires_at: expires_at,
        parked_expires_at: expires_at,
    }));
    drop(unpolled_insufficient_admit);
    assert_eq!(
        require_send(store.parked_sign_in_requirements(step_up_handle.clone(), now))
            .await
            .expect(
                "parked_sign_in_requirements after unpolled InsufficientAcr answers without a fault"
            ),
        ParkedSignInStatus::Awaiting {
            required_acr: Some(Acr::Level2),
        },
        "dropping an unpolled InsufficientAcr Sessions::admit future must not consume the step-up handle"
    );
    assert_eq!(
        require_send(store.admit(AdmissionRequest {
            handle: step_up_handle,
            session: step_up_session,
            principal: principal_id(),
            auth_strength: AuthStrength::password_only(),
            next_handle: step_up_next,
            now,
            session_expires_at: expires_at,
            parked_expires_at: expires_at,
        }))
        .await
        .expect("polled InsufficientAcr admit answers without a fault"),
        Retrieved::InsufficientAcr {
            request: Box::new(step_up_request),
            required_acr: Acr::Level2,
        },
        "polling InsufficientAcr Sessions::admit after dropping an unpolled future must consume the handle"
    );

    assert!(matches!(
        require_send(store.admit(AdmissionRequest {
            handle,
            session,
            principal: principal_id(),
            auth_strength: AuthStrength::password_only(),
            next_handle: next_handle.clone(),
            now,
            session_expires_at: expires_at,
            parked_expires_at: expires_at,
        }))
        .await
        .expect("polled admit answers without a fault"),
        Retrieved::Found(_)
    ));

    let unpolled_consume = require_send(store.consume(next_handle.clone(), now));
    drop(unpolled_consume);
    assert!(
        matches!(
            require_send(store.consume(next_handle, now))
                .await
                .expect("polled consume answers without a fault"),
            Retrieved::Found(_)
        ),
        "dropping an unpolled Sessions::consume future must not remove the parked request"
    );

    let unpolled_touch = require_send(store.touch(session, now, extended_at));
    drop(unpolled_touch);
    match require_send(store.lookup(session, now))
        .await
        .expect("lookup answers without a fault")
    {
        Recognized::Live(live) => {
            assert_eq!(
                live.expires_at(),
                expires_at,
                "dropping an unpolled Sessions::touch future must not extend the session expiry"
            );
        }
        other => panic!("expected Recognized::Live after unpolled touch, got {other:?}"),
    }

    let unpolled_destroy = require_send(store.destroy(session, now));
    drop(unpolled_destroy);
    assert!(
        matches!(
            require_send(store.lookup(session, now))
                .await
                .expect("lookup answers without a fault"),
            Recognized::Live(_)
        ),
        "dropping an unpolled Sessions::destroy future must not remove the session"
    );
    let unpolled_destroy_by_principal = require_send(store.destroy_by_principal(principal_id()));
    drop(unpolled_destroy_by_principal);
    assert!(
        matches!(
            require_send(store.lookup(session, now))
                .await
                .expect("lookup answers without a fault"),
            Recognized::Live(_)
        ),
        "dropping an unpolled Sessions::destroy_by_principal future must not remove principal sessions"
    );
    assert!(matches!(
        require_send(store.destroy(session, now))
            .await
            .expect("cleanup destroy answers without a fault"),
        Recognized::Live(_)
    ));
}

/// Verifies that unpolled [`ChallengeStore::store_challenge`] and
/// [`ChallengeStore::consume_challenge`] futures commit no side effects before
/// polling.
pub(super) async fn challenge_store_lazy_future(
    store: &dyn ChallengeStore,
    now: Timestamp,
    tag: u8,
) {
    let id = challenge_id(tag, 1);
    let expires_at = at(now, 60_000);
    let challenge = PendingChallenge::WebAuthnRegistration {
        principal: principal_id(),
        challenge: WebAuthnChallenge::from_bytes([tag; 32]),
    };

    let unpolled_store =
        require_send(store.store_challenge(id.clone(), challenge.clone(), now, expires_at));
    drop(unpolled_store);

    assert_eq!(
        require_send(store.consume_challenge(id.clone(), now))
            .await
            .expect("consume_challenge answers without a fault"),
        None,
        "dropping an unpolled ChallengeStore::store_challenge future must not persist the challenge"
    );

    assert_eq!(
        require_send(store.store_challenge(id.clone(), challenge.clone(), now, expires_at))
            .await
            .expect("polled store_challenge answers without a fault"),
        Creation::Created
    );

    let unpolled_consume = require_send(store.consume_challenge(id.clone(), now));
    drop(unpolled_consume);

    assert_eq!(
        require_send(store.consume_challenge(id, now))
            .await
            .expect("polled consume_challenge answers without a fault"),
        Some(challenge),
        "dropping an unpolled ChallengeStore::consume_challenge future must not consume the challenge"
    );
}

/// Verifies that unpolled [`ParStore::store_par`] and [`ParStore::consume_par`]
/// futures commit no side effects before polling.
pub(super) async fn par_store_lazy_future(store: &dyn ParStore, now: Timestamp, tag: u8) {
    let handle = par_handle_hash(tag, 1);
    let expires_at = at(now, 60_000);
    let cid = client_identifier();
    let request = PushedAuthorization::new(
        cid.clone(),
        Redirect::parse_stored(REDIRECT).expect("valid redirect"),
        permissions(),
        Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM").expect("valid challenge"),
    );

    let unpolled_store =
        require_send(store.store_par(handle.clone(), request.clone(), now, expires_at));
    drop(unpolled_store);

    assert_eq!(
        require_send(store.consume_par(handle.clone(), cid.clone(), now))
            .await
            .expect("consume_par answers without a fault"),
        ParLookup::Unknown,
        "dropping an unpolled ParStore::store_par future must not persist the PAR entry"
    );

    assert_eq!(
        require_send(store.store_par(handle.clone(), request.clone(), now, expires_at))
            .await
            .expect("polled store_par answers without a fault"),
        Creation::Created
    );

    let unpolled_consume = require_send(store.consume_par(handle.clone(), cid.clone(), now));
    drop(unpolled_consume);

    assert_eq!(
        require_send(store.consume_par(handle, cid, now))
            .await
            .expect("polled consume_par answers without a fault"),
        ParLookup::Found(Box::new(request)),
        "dropping an unpolled ParStore::consume_par future must not consume the PAR entry"
    );
}

/// Verifies that unpolled [`Grants::create`], [`Grants::redeem`],
/// [`Grants::issue`], [`Grants::rotate`], [`Grants::revoke`],
/// [`Grants::revoke_by_client`], [`Grants::revoke_by_principal`], and
/// [`Grants::issue_client_token`] futures commit no side effects before
/// polling.
pub(super) async fn grants_lazy_future(store: &dyn Grants, tag: u8) {
    let now = Timestamp::from_millis(50_000);
    let access_exp = at(now, 300_000);
    let refresh_exp = at(now, 3_600_000);
    let id = deterministic_grant_id(tag, 1);
    let code_hash = code(tag, 1);
    let lazy_grant = grant(id, code_hash);

    let unpolled_create = require_send(store.create(lazy_grant.clone()));
    drop(unpolled_create);

    assert_eq!(
        require_send(store.redeem(code_hash))
            .await
            .expect("redeem answers without a fault"),
        Redemption::Unknown,
        "dropping an unpolled Grants::create future must not persist the grant"
    );

    assert_eq!(
        require_send(store.create(lazy_grant))
            .await
            .expect("polled create answers without a fault"),
        Creation::Created
    );

    let unpolled_redeem = require_send(store.redeem(code_hash));
    drop(unpolled_redeem);

    assert!(
        matches!(
            require_send(store.redeem(code_hash))
                .await
                .expect("polled redeem answers without a fault"),
            Redemption::Open(open) if open.id() == &id
        ),
        "dropping an unpolled Grants::redeem future must not consume the authorization code"
    );

    let r0 = token_hash(tag, 1);
    let a0 = token_hash(tag, 2);
    let unpolled_issue = require_send(store.issue(
        id,
        IssuedTokens::new(
            Some(IssuedRefreshToken::new(r0, refresh_exp)),
            a0,
            access_exp,
            now,
        ),
    ));
    drop(unpolled_issue);
    assert_eq!(
        require_send(store.resolve(a0))
            .await
            .expect("resolve answers without a fault"),
        TokenLookup::Unknown,
        "dropping an unpolled Grants::issue future must not persist tokens"
    );

    assert_eq!(
        require_send(store.issue(
            id,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(r0, refresh_exp)),
                a0,
                access_exp,
                now,
            ),
        ))
        .await
        .expect("polled issue answers without a fault"),
        Issuance::Issued
    );

    let r1 = token_hash(tag, 3);
    let a1 = token_hash(tag, 4);
    let unpolled_rotate = require_send(store.rotate(RotationRequest::new(
        r0,
        client_identifier(),
        None,
        r1,
        a1,
        at(now, 600_000),
        at(now, 1_000),
    )));
    drop(unpolled_rotate);
    assert!(
        matches!(
            require_send(store.resolve(r0))
                .await
                .expect("resolve answers without a fault"),
            TokenLookup::Active(_)
        ),
        "dropping an unpolled Grants::rotate future must leave the active refresh token untouched"
    );

    let unpolled_revoke = require_send(store.revoke(id));
    drop(unpolled_revoke);
    assert!(
        matches!(
            require_send(store.resolve(a0))
                .await
                .expect("resolve answers without a fault"),
            TokenLookup::Active(_)
        ),
        "dropping an unpolled Grants::revoke future must not revoke the grant"
    );

    let unpolled_revoke_principal = require_send(store.revoke_by_principal(principal_id()));
    drop(unpolled_revoke_principal);
    assert!(
        matches!(
            require_send(store.resolve(a0))
                .await
                .expect("resolve answers without a fault"),
            TokenLookup::Active(_)
        ),
        "dropping an unpolled Grants::revoke_by_principal future must not revoke principal grants"
    );

    require_send(store.revoke(id))
        .await
        .expect("cleanup revoke answers without a fault");

    let cc_id = deterministic_grant_id(tag, 2);
    let cc_access = token_hash(tag, 5);
    let cc_grant = ClientTokenGrant::new(
        cc_id,
        client_id(),
        permissions(),
        audience(),
        cc_access,
        now,
        access_exp,
    );
    let unpolled_cc = require_send(store.issue_client_token(cc_grant.clone()));
    drop(unpolled_cc);
    assert_eq!(
        require_send(store.resolve(cc_access))
            .await
            .expect("resolve answers without a fault"),
        TokenLookup::Unknown,
        "dropping an unpolled Grants::issue_client_token future must not persist the service token"
    );
    assert_eq!(
        require_send(store.issue_client_token(cc_grant))
            .await
            .expect("polled issue_client_token answers without a fault"),
        Creation::Created
    );
    let unpolled_revoke_client = require_send(store.revoke_by_client(client_identifier()));
    drop(unpolled_revoke_client);
    assert!(
        matches!(
            require_send(store.resolve(cc_access))
                .await
                .expect("resolve answers without a fault"),
            TokenLookup::Active(_)
        ),
        "dropping an unpolled Grants::revoke_by_client future must not revoke client grants"
    );
    require_send(store.revoke(cc_id))
        .await
        .expect("cleanup revoke answers without a fault");
}

/// Verifies that an unpolled [`ReplayStore::consume_replay_jti`] future commits
/// no side effects before polling.
pub(super) async fn replay_store_lazy_future(store: &dyn ReplayStore, now: Timestamp, tag: u8) {
    let digest = replay_jti_hash(tag, 1);
    let expires_at = at(now, 60_000);

    let unpolled =
        require_send(store.consume_replay_jti(ReplayJtiKind::DpopProof, digest, now, expires_at));
    drop(unpolled);

    assert_eq!(
        require_send(store.consume_replay_jti(ReplayJtiKind::DpopProof, digest, now, expires_at,))
            .await
            .expect("polled consume_replay_jti answers without a fault"),
        ReplayOutcome::Accepted,
        "dropping an unpolled ReplayStore::consume_replay_jti future must not consume the jti"
    );
}

/// Verifies that unpolled [`AttemptLimiter::attempt`] and
/// [`AttemptLimiter::clear`] futures commit no side effects before polling.
pub(super) async fn attempt_limiter_lazy_future(
    limiter: &dyn AttemptLimiter,
    name: &PrincipalName,
    limit: u32,
    now: Timestamp,
) {
    require_send(limiter.clear(name.clone()))
        .await
        .expect("initial clear answers without a fault");

    for _ in 0..=limit {
        let unpolled_attempt = require_send(limiter.attempt(name.clone(), now));
        drop(unpolled_attempt);
    }

    assert_eq!(
        require_send(limiter.attempt(name.clone(), now))
            .await
            .expect("polled attempt answers without a fault"),
        Attempts::Permitted,
        "dropping unpolled AttemptLimiter::attempt futures must not consume the failure budget"
    );

    let unpolled_clear = require_send(limiter.clear(name.clone()));
    drop(unpolled_clear);

    require_send(limiter.clear(name.clone()))
        .await
        .expect("cleanup clear answers without a fault");
}

/// Verifies that unpolled [`TrustedIssuerAdmin::register`],
/// [`TrustedIssuerAdmin::put`], and [`TrustedIssuerAdmin::delete`] futures
/// commit no side effects before polling.
pub(super) async fn trusted_issuers_lazy_future(
    lookup: &dyn TrustedIssuers,
    admin: &dyn TrustedIssuerAdmin,
    raw_id: &str,
    now: Timestamp,
) {
    let lazy_id = TrustedIssuerId::parse(raw_id).expect("valid lazy issuer id");
    let lazy_issuer = TrustedIssuer::build(TrustedIssuerSpec {
        id: lazy_id.clone(),
        issuer_url: ExternalIssuerUrl::parse(&format!("https://{raw_id}.issuer.example.test"))
            .expect("valid lazy issuer URL"),
        key_source: ExternalKeySource::JwksUri(
            HttpsEndpointUrl::parse(&format!("https://{raw_id}.issuer.example.test/jwks"))
                .expect("valid lazy JWKS URI"),
        ),
        allowed_algorithms: vec![ExternalAlgorithm::Es256],
        accepted_audiences: Vec::new(),
        allowed_grants: ExternalAllowedGrants::both(),
        allowed_scopes: Scope::parse("lazy:read").expect("valid scope"),
        subject_rules: vec![SubjectMatchRule::any()],
        replay_policy: ExternalReplayPolicy::RequireUniqueJti,
        max_token_age: Lifetime::from_millis(300_000),
        enabled: true,
    })
    .expect("valid lazy trusted issuer");

    let unpolled_register = require_send(admin.register(lazy_issuer.clone(), now));
    drop(unpolled_register);

    let unpolled_put = require_send(admin.put(lazy_issuer.clone(), now));
    drop(unpolled_put);

    assert!(
        require_send(lookup.find_by_id(lazy_id.clone()))
            .await
            .expect("find_by_id answers without a fault")
            .is_none(),
        "dropping unpolled TrustedIssuerAdmin::register or put futures must not persist the issuer"
    );

    assert_eq!(
        require_send(admin.register(lazy_issuer.clone(), now))
            .await
            .expect("polled register answers without a fault"),
        Creation::Created
    );

    let unpolled_delete = require_send(admin.delete(lazy_id.clone()));
    drop(unpolled_delete);

    assert_eq!(
        require_send(lookup.find_by_id(lazy_id.clone()))
            .await
            .expect("find_by_id answers without a fault"),
        Some(lazy_issuer),
        "dropping an unpolled TrustedIssuerAdmin::delete future must not remove the issuer"
    );

    assert_eq!(
        require_send(admin.delete(lazy_id))
            .await
            .expect("cleanup delete answers without a fault"),
        Deletion::Deleted
    );
}

/// Verifies that unpolled [`QuotaLimiter::check_token_issuance`] futures
/// consume no client issuance budget before polling.
pub(super) async fn quota_limiter_lazy_future(
    limiter: &dyn QuotaLimiter,
    raw_client: &str,
    now: Timestamp,
) {
    let lazy_client = ClientIdentifier::Registered(
        ClientId::parse(raw_client).expect("valid lazy quota client id"),
    );
    for _ in 0..3 {
        let unpolled = require_send(limiter.check_token_issuance(lazy_client.clone(), 1, now));
        drop(unpolled);
    }

    assert_eq!(
        require_send(limiter.check_token_issuance(lazy_client, 1, now))
            .await
            .expect("polled check_token_issuance answers without a fault"),
        QuotaOutcome::Permitted,
        "dropping unpolled QuotaLimiter::check_token_issuance futures must not consume quota"
    );
}

/// Verifies that dropping unpolled [`ClientMetadataResolver::resolve`] futures
/// commits no state corruption and leaves subsequent polled resolution intact.
///
/// # Security Invariant
///
/// Unpolled resolution futures must defer work until polled so cancelled or
/// timed-out requests do not mutate resolver caches or trip circuit breakers.
///
/// # Panics
///
/// Panics when `resolver` faults or returns a resolution other than `expected`
/// after unpolled futures are dropped.
pub async fn client_metadata_lazy_future(
    resolver: &dyn ClientMetadataResolver,
    url: &ClientMetadataUrl,
    expected: &ClientMetadataResolution,
    now: Timestamp,
) {
    for _ in 0..3 {
        let unpolled = require_send(resolver.resolve(url.clone(), now));
        drop(unpolled);
    }
    let resolved = require_send(resolver.resolve(url.clone(), now))
        .await
        .expect("polled ClientMetadataResolver::resolve answers without a fault");
    assert_eq!(
        &resolved, expected,
        "dropping unpolled ClientMetadataResolver::resolve futures must leave polled resolution intact"
    );
}
