//! Conformance suite for [`Grants`].

use std::sync::Barrier;

use carozo::{
    ActorChain, ActorClaim, Audience, AuthStrength, CertThumbprint, ClientId, ClientIdentifier,
    ClientTokenGrant, ConfirmationClaim, Consent, Creation, Entropy, FederatedSubject, Grant,
    GrantKind, GrantedPermissions, Grants, Issuance, IssuedRefreshToken, IssuedTokens,
    NonInteractiveGrantKind, PrincipalId, RandomSource, Redemption, Rotation, RotationRequest,
    Scope, Timestamp, TokenHash, TokenKind, TokenLookup, TokenSubject,
};
use tokio::runtime::Handle;

use super::helpers::{
    CALLERS, ROUNDS, at, audience, authorization_details, binding, broadened_authorization_details,
    cimd_client_identifier, client_id, client_identifier, code, consent, deterministic_grant_id,
    grant, grant_id, jwk_thumbprint, narrowed_authorization_details, permissions, principal_id,
    require_send, scope, token_hash,
};
use super::lazy::grants_lazy_future;

/// Asserts the contract of a [`Grants`] capability.
///
/// This suite verifies unknown code refusal, single-use redemption preserving
/// full consent and [`carozo::CodeBinding`] state, duplicate `CodeHash` and
/// duplicate `GrantId` refusal without overwriting, revocation of both open and
/// consumed grants, idempotent revocation, refresh-token rotation and replay
/// revocation, [`AuthStrength`] and `auth_time` persistence on [`Grant`],
/// [`carozo::RotatedGrant`], and [`carozo::TokenRecord`], RFC 9396 empty-`Scope`
/// plus `authorization_details` grants and rotation downscoping,
/// [`ClientIdentifier::MetadataUrl`] grants and bulk revocation by client,
/// `client_credentials` token issuance and revocation, DPoP key binding on
/// authorization codes and refresh tokens, bulk revocation by principal,
/// multi-thread contention races across `redeem`, `rotate`, and `revoke`, and
/// lazy-future deferral.
///
/// # Security Invariant
///
/// This suite prints no authorization code and no digest. A failure proves that
/// a code redeemed twice, lost its proof-key binding, survived revocation, or
/// was overwritten by a duplicate creation.
///
/// # Panics
///
/// Panics when the store reports a fault where the contract specifies an
/// outcome, when any grant transition violates its contract, or when `source`
/// cannot mint an identifier.
pub async fn grants(store: &dyn Grants, source: &dyn RandomSource) {
    let entropy = Entropy::new(source);
    grants_unknown(store).await;
    grants_lifecycle_and_duplicates(store, entropy).await;
    grants_revocation(store, entropy).await;
    grants_concurrent_redeem(store, entropy).await;
    grants_concurrent_redeem_and_revoke(store, entropy).await;
    grants_issue_and_resolve(store, entropy).await;
    grants_rotation_and_replay(store, entropy).await;
    grants_concurrent_rotate(store, entropy).await;
    grants_concurrent_rotate_and_revoke(store, entropy).await;
    grants_auth_strength(store).await;
    grants_rar_and_cimd_clients(store).await;
    grants_client_credentials_and_dpop(store).await;
    grants_nhi_mtls_and_revoke_by_client(store).await;
    grants_revoke_by_principal(store).await;
    grants_lazy_future(store, 0xe2).await;
}

/// Verifies that unknown code digests report [`Redemption::Unknown`].
async fn grants_unknown(store: &dyn Grants) {
    for round in 0..ROUNDS * 4 {
        let outcome = require_send(store.redeem(code(0x01, round)))
            .await
            .expect("a redemption answers without a fault");
        assert_eq!(
            outcome,
            Redemption::Unknown,
            "an unknown code digest must report Redemption::Unknown"
        );
    }
}

/// Verifies grant creation, single-use redemption preserving `CodeBinding`, and
/// duplicate rejection on both `CodeHash` and `GrantId`.
async fn grants_lifecycle_and_duplicates(store: &dyn Grants, entropy: Entropy<'_>) {
    let id = grant_id(entropy);
    let created = grant(id, code(0x02, 0));
    assert_eq!(
        require_send(store.create(created.clone()))
            .await
            .expect("creating a fresh grant answers without a fault"),
        Creation::Created
    );

    match require_send(store.redeem(created.code()))
        .await
        .expect("redeeming a live grant answers without a fault")
    {
        Redemption::Open(open) => {
            assert_eq!(open.id(), &id, "redemption preserves the grant identifier");
            assert_eq!(
                open.consent(),
                created.consent(),
                "redemption preserves the consent decision"
            );
            assert_eq!(
                open.code(),
                created.code(),
                "redemption preserves the code digest"
            );
            assert_eq!(
                open.binding(),
                created.binding(),
                "redemption preserves the PKCE challenge and redirect binding"
            );
            assert_eq!(
                open.issued_at(),
                created.issued_at(),
                "redemption preserves the issue instant"
            );
            assert_eq!(
                open.code_expires_at(),
                created.code_expires_at(),
                "redemption preserves the code expiry instant"
            );
        }
        _ => panic!("the first redemption of a live grant must return Redemption::Open"),
    }

    assert_eq!(
        require_send(store.redeem(created.code()))
            .await
            .expect("a replay answers without a fault"),
        Redemption::Consumed(id),
        "a second redemption must report Redemption::Consumed with the grant identifier"
    );

    let duplicate_code = grant(grant_id(entropy), created.code());
    assert_eq!(
        require_send(store.create(duplicate_code))
            .await
            .expect("a duplicate code creation answers without a fault"),
        Creation::Duplicate,
        "a duplicate CodeHash must return Creation::Duplicate"
    );
    assert_eq!(
        require_send(store.redeem(created.code()))
            .await
            .expect("redemption answers without a fault"),
        Redemption::Consumed(id),
        "a duplicate CodeHash creation must leave the stored grant unchanged"
    );

    let unused_code = code(0x02, 99);
    let duplicate_id = grant(id, unused_code);
    assert_eq!(
        require_send(store.create(duplicate_id))
            .await
            .expect("a duplicate GrantId creation answers without a fault"),
        Creation::Duplicate,
        "a duplicate GrantId must return Creation::Duplicate without overwriting"
    );
    assert_eq!(
        require_send(store.redeem(unused_code))
            .await
            .expect("redemption answers without a fault"),
        Redemption::Unknown,
        "a refused duplicate GrantId creation must not index its code digest"
    );
    assert_eq!(
        require_send(store.redeem(created.code()))
            .await
            .expect("redemption answers without a fault"),
        Redemption::Consumed(id),
        "a refused duplicate GrantId creation must leave the original grant unchanged"
    );
}

/// Verifies revocation of open grants, revocation of already-consumed grants,
/// idempotence, and isolation from other grants.
async fn grants_revocation(store: &dyn Grants, entropy: Entropy<'_>) {
    let open_revoked = grant(grant_id(entropy), code(0x03, 0));
    let open_revoked_id = *open_revoked.id();
    assert_eq!(
        require_send(store.create(open_revoked.clone()))
            .await
            .expect("creating a grant succeeds"),
        Creation::Created
    );
    require_send(store.revoke(open_revoked_id))
        .await
        .expect("revoking an open grant succeeds");
    assert_eq!(
        require_send(store.redeem(open_revoked.code()))
            .await
            .expect("redeeming a revoked grant answers without a fault"),
        Redemption::Unknown,
        "a revoked open grant must report Redemption::Unknown"
    );
    require_send(store.revoke(open_revoked_id))
        .await
        .expect("a second revocation of the same grant is idempotent");

    let consumed_revoked = grant(grant_id(entropy), code(0x03, 1));
    let consumed_revoked_id = *consumed_revoked.id();
    assert_eq!(
        require_send(store.create(consumed_revoked.clone()))
            .await
            .expect("creating a grant succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(store.redeem(consumed_revoked.code()))
            .await
            .expect("redeeming succeeds"),
        Redemption::Open(_)
    ));
    assert_eq!(
        require_send(store.redeem(consumed_revoked.code()))
            .await
            .expect("replaying succeeds"),
        Redemption::Consumed(consumed_revoked_id)
    );
    require_send(store.revoke(consumed_revoked_id))
        .await
        .expect("revoking an already-consumed grant succeeds");
    assert_eq!(
        require_send(store.redeem(consumed_revoked.code()))
            .await
            .expect("redeeming after revoking a consumed grant answers without a fault"),
        Redemption::Unknown,
        "revoking a consumed grant must make later redemptions report Redemption::Unknown"
    );

    let untouched = grant(grant_id(entropy), code(0x04, 0));
    assert_eq!(
        require_send(store.create(untouched.clone()))
            .await
            .expect("creating a grant succeeds"),
        Creation::Created
    );
    require_send(store.revoke(grant_id(entropy)))
        .await
        .expect("revoking an unknown grant identifier succeeds");
    assert!(
        matches!(
            require_send(store.redeem(untouched.code()))
                .await
                .expect("redeeming an unrelated grant succeeds"),
            Redemption::Open(_)
        ),
        "revoking an unknown grant identifier must affect no other grant"
    );
}

/// Verifies that concurrent `redeem` calls on one code open the grant for
/// exactly one caller and report replay to every other caller.
async fn grants_concurrent_redeem(store: &dyn Grants, entropy: Entropy<'_>) {
    let runtime = Handle::current();
    for round in 0..ROUNDS {
        let id = grant_id(entropy);
        let presented = code(0x05, round);
        assert_eq!(
            require_send(store.create(grant(id, presented)))
                .await
                .expect("creating a round grant succeeds"),
            Creation::Created
        );
        let barrier = Barrier::new(CALLERS);
        let mut opened = 0_u32;
        let mut consumed = 0_u32;
        let mut unknown = 0_u32;
        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for _ in 0..CALLERS {
                let runtime = &runtime;
                let barrier = &barrier;
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.redeem(presented)))
                        .expect("a concurrent redemption answers without a fault")
                }));
            }
            for thread in threads {
                match thread.join().expect("the caller completes") {
                    Redemption::Open(open) => {
                        opened += 1;
                        assert_eq!(
                            open.id(),
                            &id,
                            "round {round}: the winning caller receives the created grant"
                        );
                    }
                    Redemption::Consumed(named) => {
                        consumed += 1;
                        assert_eq!(
                            named.as_bytes(),
                            id.as_bytes(),
                            "round {round}: every replay names the compromised grant"
                        );
                    }
                    _ => unknown += 1,
                }
            }
        });
        assert_eq!(
            (opened, consumed, unknown),
            (1, CALLERS as u32 - 1, 0),
            "round {round}: exactly one caller must redeem the code and every other caller must observe replay"
        );
    }
}

/// Verifies that concurrent `redeem` and `revoke` leave the grant revoked with
/// no subsequent redemption succeeding.
async fn grants_concurrent_redeem_and_revoke(store: &dyn Grants, entropy: Entropy<'_>) {
    let runtime = Handle::current();
    for round in 0..ROUNDS {
        let id = grant_id(entropy);
        let presented = code(0x06, round);
        assert_eq!(
            require_send(store.create(grant(id, presented)))
                .await
                .expect("creating a round grant succeeds"),
            Creation::Created
        );
        let barrier = Barrier::new(2);
        let redeemed = std::thread::scope(|scope| {
            let left = {
                let runtime = &runtime;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.redeem(presented)))
                        .expect("a concurrent redemption answers without a fault")
                })
            };
            let right = {
                let runtime = &runtime;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.revoke(id)))
                        .expect("a concurrent revocation answers without a fault")
                })
            };
            right.join().expect("revoke caller completes");
            left.join().expect("redeem caller completes")
        });
        assert!(
            !matches!(redeemed, Redemption::Consumed(_)),
            "round {round}: a redemption racing revocation must return Open or Unknown"
        );
        assert_eq!(
            require_send(store.redeem(presented))
                .await
                .expect("post-revocation redemption answers without a fault"),
            Redemption::Unknown,
            "round {round}: no redemption can succeed after revocation"
        );
    }
}

/// Verifies `issue` eligibility guards, duplicate digest refusal, and `resolve`
/// semantics for both refresh and access tokens.
async fn grants_issue_and_resolve(store: &dyn Grants, entropy: Entropy<'_>) {
    let now = Timestamp::from_millis(10_000);
    let access_exp = at(now, 300_000);
    let refresh_exp = at(now, 86_400_000);

    // Unknown and unredeemed (open) grants are not eligible for token issuance.
    let missing_id = grant_id(entropy);
    let initial = IssuedTokens::new(
        Some(IssuedRefreshToken::new(token_hash(0x10, 0), refresh_exp)),
        token_hash(0x11, 0),
        access_exp,
        now,
    );
    assert_eq!(
        require_send(store.issue(missing_id, initial.clone()))
            .await
            .expect("issuing on missing grant answers without a fault"),
        Issuance::NotEligible
    );

    let open_grant = grant(grant_id(entropy), code(0x10, 0));
    let open_grant_id = *open_grant.id();
    assert_eq!(
        require_send(store.create(open_grant.clone()))
            .await
            .expect("creating grant succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.issue(open_grant_id, initial.clone()))
            .await
            .expect("issuing on open grant answers without a fault"),
        Issuance::NotEligible
    );

    // Redeem the grant, then issue initial tokens.
    assert!(matches!(
        require_send(store.redeem(open_grant.code()))
            .await
            .expect("redeeming succeeds"),
        Redemption::Open(_)
    ));

    // Identical access and refresh digests are refused as duplicate.
    let colliding = IssuedTokens::new(
        Some(IssuedRefreshToken::new(token_hash(0x12, 0), refresh_exp)),
        token_hash(0x12, 0),
        access_exp,
        now,
    );
    assert_eq!(
        require_send(store.issue(open_grant_id, colliding))
            .await
            .expect("colliding digests report Duplicate"),
        Issuance::Duplicate
    );

    let refresh_0 = token_hash(0x13, 0);
    let access_0 = token_hash(0x14, 0);
    assert_eq!(
        require_send(store.issue(
            open_grant_id,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(refresh_0, refresh_exp)),
                access_0,
                access_exp,
                now,
            ),
        ))
        .await
        .expect("issuing initial tokens succeeds"),
        Issuance::Issued
    );

    // A second issuance on the same grant reports Duplicate.
    assert_eq!(
        require_send(store.issue(
            open_grant_id,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(token_hash(0x13, 1), refresh_exp)),
                token_hash(0x14, 1),
                access_exp,
                now,
            ),
        ))
        .await
        .expect("second issuance reports Duplicate"),
        Issuance::Duplicate
    );

    // Resolve returns Active for both tokens and Unknown for absent digests.
    assert_eq!(
        require_send(store.resolve(token_hash(0x19, 99)))
            .await
            .expect("resolving unknown digest succeeds"),
        TokenLookup::Unknown
    );
    match require_send(store.resolve(refresh_0))
        .await
        .expect("resolving active refresh token succeeds")
    {
        TokenLookup::Active(record) => {
            assert_eq!(record.grant_id(), &open_grant_id);
            assert_eq!(record.kind(), TokenKind::Refresh);
            assert_eq!(record.grant_kind(), GrantKind::AuthorizationCode);
            assert_eq!(record.client(), open_grant.consent().client());
            assert_eq!(
                record.subject(),
                &TokenSubject::Principal(open_grant.consent().principal().clone())
            );
            assert_eq!(record.scopes(), open_grant.consent().scopes());
            assert_eq!(record.audience(), open_grant.consent().audience());
            assert_eq!(record.issued_at(), now);
            assert_eq!(record.expires_at(), refresh_exp);
        }
        other => panic!("expected Active refresh record, got {other:?}"),
    }
    match require_send(store.resolve(access_0))
        .await
        .expect("resolving active access token succeeds")
    {
        TokenLookup::Active(record) => {
            assert_eq!(record.grant_id(), &open_grant_id);
            assert_eq!(record.kind(), TokenKind::Access);
            assert_eq!(record.grant_kind(), GrantKind::AuthorizationCode);
            assert_eq!(record.issued_at(), now);
            assert_eq!(record.expires_at(), access_exp);
        }
        other => panic!("expected Active access record, got {other:?}"),
    }

    // Revoking the grant marks both tokens Inactive.
    require_send(store.revoke(open_grant_id))
        .await
        .expect("revoking grant succeeds");
    assert_eq!(
        require_send(store.resolve(refresh_0))
            .await
            .expect("resolving revoked refresh token succeeds"),
        TokenLookup::Inactive {
            grant_id: open_grant_id,
            client: client_identifier(),
            kind: TokenKind::Refresh,
        }
    );
    assert_eq!(
        require_send(store.resolve(access_0))
            .await
            .expect("resolving revoked access token succeeds"),
        TokenLookup::Inactive {
            grant_id: open_grant_id,
            client: client_identifier(),
            kind: TokenKind::Access,
        }
    );

    // Access-only grant (no refresh token) also issues and resolves cleanly.
    let access_only = grant(grant_id(entropy), code(0x10, 1));
    assert_eq!(
        require_send(store.create(access_only.clone()))
            .await
            .expect("creating access-only grant succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(store.redeem(access_only.code()))
            .await
            .expect("redeeming access-only grant succeeds"),
        Redemption::Open(_)
    ));
    let sole_access = token_hash(0x15, 0);
    assert_eq!(
        require_send(store.issue(
            *access_only.id(),
            IssuedTokens::new(None, sole_access, access_exp, now),
        ))
        .await
        .expect("issuing access-only token succeeds"),
        Issuance::Issued
    );
    assert!(matches!(
        require_send(store.resolve(sole_access))
            .await
            .expect("resolving sole access token succeeds"),
        TokenLookup::Active(_)
    ));
}

/// Verifies refresh rotation chaining, absolute expiry preservation,
/// non-destructive client-mismatch and scope-exceeded checks, and full grant
/// revocation upon replay of any rotated refresh token.
async fn grants_rotation_and_replay(store: &dyn Grants, entropy: Entropy<'_>) {
    let now = Timestamp::from_millis(20_000);
    let access_exp = at(now, 300_000);
    let refresh_exp = at(now, 3_600_000);

    let base_grant = grant(grant_id(entropy), code(0x20, 0));
    let base_id = *base_grant.id();
    assert_eq!(
        require_send(store.create(base_grant.clone()))
            .await
            .expect("creating grant succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(store.redeem(base_grant.code()))
            .await
            .expect("redeeming succeeds"),
        Redemption::Open(_)
    ));
    let r0 = token_hash(0x21, 0);
    let a0 = token_hash(0x22, 0);
    assert_eq!(
        require_send(store.issue(
            base_id,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(r0, refresh_exp)),
                a0,
                access_exp,
                now,
            ),
        ))
        .await
        .expect("issuing initial family succeeds"),
        Issuance::Issued
    );

    // Presenting an access token digest to rotate reports Unknown.
    assert_eq!(
        require_send(store.rotate(RotationRequest::new(
            a0,
            client_identifier(),
            None,
            token_hash(0x21, 99),
            token_hash(0x22, 99),
            at(now, 600_000),
            at(now, 1_000),
        )))
        .await
        .expect("rotating an access digest answers without a fault"),
        Rotation::Unknown
    );

    // Wrong client must return ClientMismatch without burning r0.
    let other_client =
        ClientIdentifier::Registered(ClientId::parse("other-client").expect("valid client id"));
    assert_eq!(
        require_send(store.rotate(RotationRequest::new(
            r0,
            other_client,
            None,
            token_hash(0x21, 10),
            token_hash(0x22, 10),
            at(now, 600_000),
            at(now, 1_000),
        )))
        .await
        .expect("wrong client answers without a fault"),
        Rotation::ClientMismatch(base_id)
    );

    // Widened scope must return ScopeExceeded without burning r0.
    let wide_scope = Scope::parse("conformance:read conformance:write").expect("valid scope");
    assert_eq!(
        require_send(store.rotate(RotationRequest::new(
            r0,
            client_identifier(),
            Some(wide_scope),
            token_hash(0x21, 11),
            token_hash(0x22, 11),
            at(now, 600_000),
            at(now, 1_000),
        )))
        .await
        .expect("widened scope answers without a fault"),
        Rotation::ScopeExceeded(base_id)
    );

    // Exact expiry boundary reports Expired without burning r0.
    assert_eq!(
        require_send(store.rotate(RotationRequest::new(
            r0,
            client_identifier(),
            None,
            token_hash(0x21, 12),
            token_hash(0x22, 12),
            at(refresh_exp, 300_000),
            refresh_exp,
        )))
        .await
        .expect("expiry boundary answers without a fault"),
        Rotation::Expired(base_id)
    );

    // Rotate r0 -> r1 -> r2 cleanly, preserving absolute refresh expiry.
    let r1 = token_hash(0x21, 1);
    let a1 = token_hash(0x22, 1);
    let t1 = at(now, 10_000);
    match require_send(store.rotate(RotationRequest::new(
        r0,
        client_identifier(),
        Some(scope()),
        r1,
        a1,
        at(t1, 300_000),
        t1,
    )))
    .await
    .expect("first rotation answers without a fault")
    {
        Rotation::Rotated(rotated) => {
            assert_eq!(rotated.grant_id(), &base_id);
            assert_eq!(rotated.generation(), 1);
            assert_eq!(rotated.refresh_expires_at(), refresh_exp);
            assert_eq!(rotated.consent(), base_grant.consent());
        }
        other => panic!("expected Rotated for r0 -> r1, got {other:?}"),
    }

    // r0 is now Inactive while r1 and a1 are Active.
    assert_eq!(
        require_send(store.resolve(r0))
            .await
            .expect("resolving rotated r0 succeeds"),
        TokenLookup::Inactive {
            grant_id: base_id,
            client: client_identifier(),
            kind: TokenKind::Refresh,
        }
    );
    assert!(matches!(
        require_send(store.resolve(r1))
            .await
            .expect("resolving r1 succeeds"),
        TokenLookup::Active(_)
    ));

    let r2 = token_hash(0x21, 2);
    let a2 = token_hash(0x22, 2);
    let t2 = at(now, 20_000);
    match require_send(store.rotate(RotationRequest::new(
        r1,
        client_identifier(),
        None,
        r2,
        a2,
        at(t2, 300_000),
        t2,
    )))
    .await
    .expect("second rotation answers without a fault")
    {
        Rotation::Rotated(rotated) => {
            assert_eq!(rotated.generation(), 2);
            assert_eq!(rotated.refresh_expires_at(), refresh_exp);
        }
        other => panic!("expected Rotated for r1 -> r2, got {other:?}"),
    }

    // Replay of ancestor r0 must revoke the entire grant atomically.
    let t3 = at(now, 30_000);
    assert_eq!(
        require_send(store.rotate(RotationRequest::new(
            r0,
            client_identifier(),
            None,
            token_hash(0x21, 3),
            token_hash(0x22, 3),
            at(t3, 300_000),
            t3,
        )))
        .await
        .expect("replay answers without a fault"),
        Rotation::Replayed(base_id)
    );

    // Successor r2 can no longer rotate and all tokens resolve as Inactive.
    assert_eq!(
        require_send(store.rotate(RotationRequest::new(
            r2,
            client_identifier(),
            None,
            token_hash(0x21, 4),
            token_hash(0x22, 4),
            at(t3, 300_000),
            t3,
        )))
        .await
        .expect("post-replay rotation of r2 answers without a fault"),
        Rotation::Unknown
    );
    for token in [r0, r1, r2, a0, a1, a2] {
        assert!(
            matches!(
                require_send(store.resolve(token))
                    .await
                    .expect("post-replay resolve succeeds"),
                TokenLookup::Inactive { .. }
            ),
            "every token in a replay-revoked grant must resolve as Inactive"
        );
    }
}

/// Verifies that racing `rotate` calls on one refresh token succeed for
/// exactly one caller, trigger replay revocation for losers, and leave the
/// successor token unusable after the race.
async fn grants_concurrent_rotate(store: &dyn Grants, entropy: Entropy<'_>) {
    let runtime = Handle::current();
    let now = Timestamp::from_millis(30_000);
    let access_exp = at(now, 300_000);
    let refresh_exp = at(now, 3_600_000);

    for round in 0..ROUNDS {
        let id = grant_id(entropy);
        let g = grant(id, code(0x30, round));
        assert_eq!(
            require_send(store.create(g.clone()))
                .await
                .expect("creating round grant succeeds"),
            Creation::Created
        );
        assert!(matches!(
            require_send(store.redeem(g.code()))
                .await
                .expect("redeeming round grant succeeds"),
            Redemption::Open(_)
        ));
        let r0 = token_hash(0x31, round);
        let a0 = token_hash(0x32, round);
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
            .expect("issuing initial tokens succeeds"),
            Issuance::Issued
        );

        let barrier = Barrier::new(CALLERS);
        let mut rotated = 0_u32;
        let mut replayed = 0_u32;
        let mut unknown = 0_u32;
        let mut winning_next: Option<TokenHash> = None;

        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for slot in 0..CALLERS {
                let runtime = &runtime;
                let barrier = &barrier;
                let idx = round * CALLERS as u32 + slot as u32;
                let next_r = token_hash(0x33, idx);
                let next_a = token_hash(0x34, idx);
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    let outcome = runtime
                        .block_on(require_send(store.rotate(RotationRequest::new(
                            r0,
                            client_identifier(),
                            None,
                            next_r,
                            next_a,
                            at(now, 600_000),
                            at(now, 1_000),
                        ))))
                        .expect("concurrent rotate answers without a fault");
                    (outcome, next_r)
                }));
            }
            for thread in threads {
                let (outcome, next_r) = thread.join().expect("caller completes");
                match outcome {
                    Rotation::Rotated(grant_state) => {
                        rotated += 1;
                        assert_eq!(grant_state.grant_id(), &id);
                        assert_eq!(grant_state.generation(), 1);
                        winning_next = Some(next_r);
                    }
                    Rotation::Replayed(compromised) => {
                        replayed += 1;
                        assert_eq!(compromised, id);
                    }
                    Rotation::Unknown => {
                        unknown += 1;
                    }
                    other => {
                        panic!("round {round}: unexpected concurrent rotation outcome {other:?}")
                    }
                }
            }
        });

        assert_eq!(
            rotated, 1,
            "round {round}: exactly one racing caller may rotate the refresh token"
        );
        assert!(
            replayed >= 1,
            "round {round}: at least one racing loser must observe replay and revoke the grant"
        );
        assert_eq!(
            rotated + replayed + unknown,
            CALLERS as u32,
            "round {round}: every caller must resolve to Rotated, Replayed, or Unknown"
        );

        let successor = winning_next.expect("one winner produced a successor refresh token");
        assert_eq!(
            require_send(store.rotate(RotationRequest::new(
                successor,
                client_identifier(),
                None,
                token_hash(0x35, round),
                token_hash(0x36, round),
                at(now, 900_000),
                at(now, 2_000),
            )))
            .await
            .expect("post-race rotation answers without a fault"),
            Rotation::Unknown,
            "round {round}: replay revocation must invalidate the winning successor refresh token"
        );
        assert!(
            matches!(
                require_send(store.resolve(successor))
                    .await
                    .expect("post-race resolve succeeds"),
                TokenLookup::Inactive { .. }
            ),
            "round {round}: successor refresh token must resolve as Inactive after replay revocation"
        );
    }
}

/// Verifies that concurrent `rotate` and `revoke` never leave an active
/// refresh token after revocation commits.
async fn grants_concurrent_rotate_and_revoke(store: &dyn Grants, entropy: Entropy<'_>) {
    let runtime = Handle::current();
    let now = Timestamp::from_millis(40_000);
    let access_exp = at(now, 300_000);
    let refresh_exp = at(now, 3_600_000);

    for round in 0..ROUNDS {
        let id = grant_id(entropy);
        let g = grant(id, code(0x40, round));
        assert_eq!(
            require_send(store.create(g.clone()))
                .await
                .expect("creating round grant succeeds"),
            Creation::Created
        );
        assert!(matches!(
            require_send(store.redeem(g.code()))
                .await
                .expect("redeeming round grant succeeds"),
            Redemption::Open(_)
        ));
        let r0 = token_hash(0x41, round);
        let a0 = token_hash(0x42, round);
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
            .expect("issuing initial tokens succeeds"),
            Issuance::Issued
        );

        let next_r = token_hash(0x43, round);
        let next_a = token_hash(0x44, round);
        let barrier = Barrier::new(2);
        let outcome = std::thread::scope(|scope| {
            let left = {
                let runtime = &runtime;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.rotate(RotationRequest::new(
                            r0,
                            client_identifier(),
                            None,
                            next_r,
                            next_a,
                            at(now, 600_000),
                            at(now, 1_000),
                        ))))
                        .expect("concurrent rotate answers without a fault")
                })
            };
            let right = {
                let runtime = &runtime;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.revoke(id)))
                        .expect("concurrent revoke answers without a fault")
                })
            };
            right.join().expect("revoke completes");
            left.join().expect("rotate completes")
        });

        assert!(
            matches!(outcome, Rotation::Rotated(_) | Rotation::Unknown),
            "round {round}: rotate racing revoke must return Rotated or Unknown, got {outcome:?}"
        );
        for candidate in [r0, next_r] {
            assert_eq!(
                require_send(store.rotate(RotationRequest::new(
                    candidate,
                    client_identifier(),
                    None,
                    token_hash(0x45, round),
                    token_hash(0x46, round),
                    at(now, 900_000),
                    at(now, 2_000),
                )))
                .await
                .expect("post-revoke rotation answers without a fault"),
                Rotation::Unknown,
                "round {round}: no refresh token can rotate after revocation"
            );
        }
        assert!(
            !matches!(
                require_send(store.resolve(next_r))
                    .await
                    .expect("post-revoke resolve succeeds"),
                TokenLookup::Active(_)
            ),
            "round {round}: successor refresh token must never remain Active after revocation"
        );
    }
}

/// Verifies that a [`Grants`] capability persists exact [`AuthStrength`] and
/// `auth_time` across grant creation, code redemption, token issuance, refresh
/// rotation, and token resolution.
async fn grants_auth_strength(grants: &dyn Grants) {
    let now = Timestamp::from_millis(1_700_000_300_000);
    let access_exp = at(now, 300_000);
    let refresh_exp = at(now, 3_600_000);

    for (index, strength) in [
        AuthStrength::passkey_user_verified(),
        AuthStrength::passkey_presence_only(),
        AuthStrength::password_and_totp(),
    ]
    .into_iter()
    .enumerate()
    {
        let idx = index as u32;
        let id = deterministic_grant_id(0xb0, idx);
        let code_hash = code(0xb0, idx);
        let auth_time = Timestamp::from_millis(1_700_000_250_000 + i64::from(idx) * 1_000);
        let created = Grant::new(id, consent(), code_hash, binding(), now, at(now, 60_000))
            .with_oidc(None, auth_time)
            .with_auth_strength(strength);

        assert_eq!(
            require_send(grants.create(created))
                .await
                .expect("creating grant with AuthStrength answers without a fault"),
            Creation::Created
        );

        match require_send(grants.redeem(code_hash))
            .await
            .expect("redeeming grant answers without a fault")
        {
            Redemption::Open(redeemed) => {
                assert_eq!(
                    redeemed.auth_time(),
                    auth_time,
                    "redeem must preserve the exact auth_time stored at create"
                );
                assert_eq!(
                    redeemed.auth_strength(),
                    strength,
                    "redeem must preserve the exact AuthStrength stored at create"
                );
            }
            other => panic!("expected Redemption::Open, got {other:?}"),
        }

        let r0 = token_hash(0xb1, idx);
        let a0 = token_hash(0xb2, idx);
        assert_eq!(
            require_send(grants.issue(
                id,
                IssuedTokens::new(
                    Some(IssuedRefreshToken::new(r0, refresh_exp)),
                    a0,
                    access_exp,
                    now,
                ),
            ))
            .await
            .expect("issuing initial tokens answers without a fault"),
            Issuance::Issued
        );

        match require_send(grants.resolve(a0))
            .await
            .expect("resolving initial access token answers without a fault")
        {
            TokenLookup::Active(record) => {
                assert_eq!(
                    record.auth_time(),
                    Some(auth_time),
                    "resolve on initial access token must preserve grant auth_time"
                );
                assert_eq!(
                    record.auth_strength(),
                    Some(strength),
                    "resolve on initial access token must preserve grant AuthStrength"
                );
            }
            other => panic!("expected TokenLookup::Active for initial access token, got {other:?}"),
        }

        let r1 = token_hash(0xb3, idx);
        let a1 = token_hash(0xb4, idx);
        let rotate_at = at(now, 10_000);
        match require_send(grants.rotate(RotationRequest::new(
            r0,
            client_identifier(),
            None,
            r1,
            a1,
            at(rotate_at, 300_000),
            rotate_at,
        )))
        .await
        .expect("rotating refresh token answers without a fault")
        {
            Rotation::Rotated(rotated) => {
                assert_eq!(
                    rotated.auth_time(),
                    auth_time,
                    "rotate must preserve the exact auth_time on RotatedGrant"
                );
                assert_eq!(
                    rotated.auth_strength(),
                    strength,
                    "rotate must preserve the exact AuthStrength on RotatedGrant"
                );
            }
            other => panic!("expected Rotation::Rotated, got {other:?}"),
        }

        match require_send(grants.resolve(a1))
            .await
            .expect("resolving rotated access token answers without a fault")
        {
            TokenLookup::Active(record) => {
                assert_eq!(
                    record.auth_time(),
                    Some(auth_time),
                    "resolve on rotated access token must preserve grant auth_time"
                );
                assert_eq!(
                    record.auth_strength(),
                    Some(strength),
                    "resolve on rotated access token must preserve grant AuthStrength"
                );
            }
            other => panic!("expected TokenLookup::Active for rotated access token, got {other:?}"),
        }

        require_send(grants.revoke(id))
            .await
            .expect("revoking conformance grant succeeds");
    }
}

/// Verifies RFC 9396 empty-`Scope` plus `authorization_details` grants,
/// rotation narrowing versus [`Rotation::AuthorizationDetailsExceeded`]
/// (including narrowed `requested_audience` excluding an inherited
/// `authorization_details` location), non-interactive RAR grants, and
/// [`ClientIdentifier::MetadataUrl`] grants with [`Grants::revoke_by_client`].
async fn grants_rar_and_cimd_clients(grants: &dyn Grants) {
    let now = Timestamp::from_millis(1_700_000_400_000);
    let access_exp = at(now, 300_000);
    let refresh_exp = at(now, 3_600_000);
    let full_rar = authorization_details();
    let narrowed_rar = narrowed_authorization_details();
    let broadened_rar = broadened_authorization_details();

    // 1. Interactive grant with empty Scope and non-empty authorization_details
    //    round-trips through create -> redeem -> issue -> resolve -> rotate.
    let rar_grant_id = deterministic_grant_id(0xb8, 1);
    let rar_code = code(0xb8, 1);
    let rar_consent = Consent::new(
        client_identifier(),
        principal_id(),
        GrantedPermissions::from_authorization_details(full_rar.clone()),
        audience(),
    );
    let rar_auth_time = Timestamp::from_millis(1_700_000_390_000);
    let rar_grant = Grant::new(
        rar_grant_id,
        rar_consent,
        rar_code,
        binding(),
        now,
        at(now, 60_000),
    )
    .with_oidc(None, rar_auth_time)
    .with_auth_strength(AuthStrength::passkey_user_verified());

    assert_eq!(
        require_send(grants.create(rar_grant))
            .await
            .expect("creating empty-scope RAR grant answers without a fault"),
        Creation::Created
    );
    match require_send(grants.redeem(rar_code))
        .await
        .expect("redeeming empty-scope RAR grant answers without a fault")
    {
        Redemption::Open(redeemed) => {
            assert!(redeemed.consent().scopes().is_empty());
            assert_eq!(
                redeemed.consent().authorization_details(),
                Some(&full_rar),
                "redeem must preserve authorization_details on Consent"
            );
        }
        other => panic!("expected Redemption::Open, got {other:?}"),
    }

    let rar_r0 = token_hash(0xb8, 1);
    let rar_a0 = token_hash(0xb8, 2);
    assert_eq!(
        require_send(grants.issue(
            rar_grant_id,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(rar_r0, refresh_exp)),
                rar_a0,
                access_exp,
                now,
            ),
        ))
        .await
        .expect("issuing initial tokens for RAR grant answers without a fault"),
        Issuance::Issued
    );
    match require_send(grants.resolve(rar_a0))
        .await
        .expect("resolving initial RAR access token succeeds")
    {
        TokenLookup::Active(record) => {
            assert!(record.scopes().is_empty());
            assert_eq!(
                record.authorization_details(),
                Some(&full_rar),
                "initial RAR access token must carry the consented authorization_details"
            );
            assert_eq!(record.auth_time(), Some(rar_auth_time));
            assert_eq!(
                record.auth_strength(),
                Some(AuthStrength::passkey_user_verified())
            );
        }
        other => panic!("expected TokenLookup::Active for RAR access token, got {other:?}"),
    }

    // Broadening authorization_details must return AuthorizationDetailsExceeded
    // without burning rar_r0.
    let rotate_at = at(now, 10_000);
    let rar_r1 = token_hash(0xb8, 3);
    let rar_a1 = token_hash(0xb8, 4);
    assert_eq!(
        require_send(
            grants.rotate(
                RotationRequest::new(
                    rar_r0,
                    client_identifier(),
                    None,
                    rar_r1,
                    rar_a1,
                    at(rotate_at, 300_000),
                    rotate_at,
                )
                .with_requested_authorization_details(Some(broadened_rar.clone())),
            )
        )
        .await
        .expect("rotating with broadened RAR answers without a fault"),
        Rotation::AuthorizationDetailsExceeded(rar_grant_id),
        "broadening authorization_details must fail with AuthorizationDetailsExceeded"
    );
    assert!(
        matches!(
            require_send(grants.resolve(rar_r0))
                .await
                .expect("resolve after AuthorizationDetailsExceeded succeeds"),
            TokenLookup::Active(_)
        ),
        "AuthorizationDetailsExceeded must leave the refresh token untouched"
    );

    // Narrowing authorization_details succeeds: a1 carries narrowed_rar while
    // r1 continues to preserve the full consented authorization_details.
    match require_send(
        grants.rotate(
            RotationRequest::new(
                rar_r0,
                client_identifier(),
                None,
                rar_r1,
                rar_a1,
                at(rotate_at, 300_000),
                rotate_at,
            )
            .with_requested_authorization_details(Some(narrowed_rar.clone())),
        ),
    )
    .await
    .expect("rotating with narrowed RAR answers without a fault")
    {
        Rotation::Rotated(rotated) => {
            assert_eq!(rotated.generation(), 1);
            assert_eq!(
                rotated.consent().authorization_details(),
                Some(&full_rar),
                "RotatedGrant must preserve the original consented authorization_details"
            );
        }
        other => panic!("expected Rotation::Rotated for narrowed RAR, got {other:?}"),
    }
    match require_send(grants.resolve(rar_a1))
        .await
        .expect("resolving narrowed RAR access token succeeds")
    {
        TokenLookup::Active(record) => {
            assert_eq!(
                record.authorization_details(),
                Some(&narrowed_rar),
                "rotated access token must carry the narrowed authorization_details"
            );
            assert!(record.scopes().is_empty());
        }
        other => {
            panic!("expected TokenLookup::Active for narrowed RAR access token, got {other:?}")
        }
    }
    match require_send(grants.resolve(rar_r1))
        .await
        .expect("resolving rotated RAR refresh token succeeds")
    {
        TokenLookup::Active(record) => {
            assert_eq!(
                record.authorization_details(),
                Some(&full_rar),
                "rotated refresh token must retain the full consented authorization_details"
            );
        }
        other => {
            panic!("expected TokenLookup::Active for rotated RAR refresh token, got {other:?}")
        }
    }
    require_send(grants.revoke(rar_grant_id))
        .await
        .expect("cleanup revoke succeeds");

    // 2. Requesting authorization_details during rotation of a grant that has
    //    no authorization_details must return AuthorizationDetailsExceeded.
    let plain_grant_id = deterministic_grant_id(0xb8, 2);
    let plain_code = code(0xb8, 2);
    assert_eq!(
        require_send(grants.create(Grant::new(
            plain_grant_id,
            consent(),
            plain_code,
            binding(),
            now,
            at(now, 60_000),
        )))
        .await
        .expect("creating plain grant succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(grants.redeem(plain_code))
            .await
            .expect("redeeming plain grant succeeds"),
        Redemption::Open(_)
    ));
    let plain_r0 = token_hash(0xb8, 5);
    let plain_a0 = token_hash(0xb8, 6);
    assert_eq!(
        require_send(grants.issue(
            plain_grant_id,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(plain_r0, refresh_exp)),
                plain_a0,
                access_exp,
                now,
            ),
        ))
        .await
        .expect("issuing plain grant tokens succeeds"),
        Issuance::Issued
    );
    assert_eq!(
        require_send(
            grants.rotate(
                RotationRequest::new(
                    plain_r0,
                    client_identifier(),
                    None,
                    token_hash(0xb8, 7),
                    token_hash(0xb8, 8),
                    at(rotate_at, 300_000),
                    rotate_at,
                )
                .with_requested_authorization_details(Some(narrowed_rar.clone())),
            )
        )
        .await
        .expect("rotating plain grant with RAR answers without a fault"),
        Rotation::AuthorizationDetailsExceeded(plain_grant_id),
        "requesting authorization_details on a scope-only grant must return AuthorizationDetailsExceeded"
    );
    require_send(grants.revoke(plain_grant_id))
        .await
        .expect("cleanup revoke succeeds");

    // 2b. Narrowing requested_audience during rotation so that it excludes an
    //     inherited authorization_details location must fail with
    //     AuthorizationDetailsExceeded without consuming the refresh token.
    let multi_aud = Audience::parse(&["https://api.example.test", "https://orders.example.test"])
        .expect("valid multi audience");
    let narrow_api = Audience::parse_single("https://api.example.test").expect("valid audience");
    let narrow_orders =
        Audience::parse_single("https://orders.example.test").expect("valid audience");
    let loc_grant_id = deterministic_grant_id(0xba, 1);
    let loc_code = code(0xba, 1);
    let loc_consent = Consent::new(
        client_identifier(),
        principal_id(),
        GrantedPermissions::from_authorization_details(full_rar.clone()),
        multi_aud,
    );
    assert_eq!(
        require_send(grants.create(Grant::new(
            loc_grant_id,
            loc_consent,
            loc_code,
            binding(),
            now,
            at(now, 60_000),
        )))
        .await
        .expect("creating multi-audience RAR grant answers without a fault"),
        Creation::Created
    );
    assert!(matches!(
        require_send(grants.redeem(loc_code))
            .await
            .expect("redeeming multi-audience RAR grant succeeds"),
        Redemption::Open(_)
    ));
    let loc_r0 = token_hash(0xba, 1);
    let loc_a0 = token_hash(0xba, 2);
    assert_eq!(
        require_send(grants.issue(
            loc_grant_id,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(loc_r0, refresh_exp)),
                loc_a0,
                access_exp,
                now,
            ),
        ))
        .await
        .expect("issuing initial tokens for multi-audience RAR grant succeeds"),
        Issuance::Issued
    );
    let loc_r1 = token_hash(0xba, 3);
    let loc_a1 = token_hash(0xba, 4);
    assert_eq!(
        require_send(
            grants.rotate(
                RotationRequest::new(
                    loc_r0,
                    client_identifier(),
                    None,
                    loc_r1,
                    loc_a1,
                    at(rotate_at, 300_000),
                    rotate_at,
                )
                .with_requested_audience(Some(narrow_orders)),
            )
        )
        .await
        .expect("rotating with audience excluding inherited RAR location answers without a fault"),
        Rotation::AuthorizationDetailsExceeded(loc_grant_id),
        "narrowed requested_audience excluding an inherited authorization_details location must fail with AuthorizationDetailsExceeded"
    );
    assert!(
        matches!(
            require_send(grants.resolve(loc_r0))
                .await
                .expect("resolve after inherited location refusal succeeds"),
            TokenLookup::Active(_)
        ),
        "AuthorizationDetailsExceeded from audience narrowing must leave the refresh token untouched"
    );
    assert!(
        matches!(
            require_send(
                grants.rotate(
                    RotationRequest::new(
                        loc_r0,
                        client_identifier(),
                        None,
                        loc_r1,
                        loc_a1,
                        at(rotate_at, 300_000),
                        rotate_at,
                    )
                    .with_requested_audience(Some(narrow_api.clone())),
                )
            )
            .await
            .expect("rotating with audience covering inherited RAR location succeeds"),
            Rotation::Rotated(ref rotated) if rotated.generation() == 1
        ),
        "narrowed requested_audience covering all inherited authorization_details locations must rotate"
    );
    match require_send(grants.resolve(loc_a1))
        .await
        .expect("resolving rotated RAR access token with narrowed audience succeeds")
    {
        TokenLookup::Active(record) => {
            assert_eq!(record.audience(), &narrow_api);
            assert_eq!(record.authorization_details(), Some(&full_rar));
        }
        other => panic!("expected TokenLookup::Active for rotated RAR access token, got {other:?}"),
    }
    require_send(grants.revoke(loc_grant_id))
        .await
        .expect("cleanup revoke succeeds");

    // 3. Non-interactive ClientTokenGrant with empty Scope + authorization_details.
    let ni_rar_id = deterministic_grant_id(0xb8, 3);
    let ni_rar_access = token_hash(0xb8, 9);
    let ni_rar_grant = ClientTokenGrant::new_non_interactive(
        ni_rar_id,
        client_identifier(),
        TokenSubject::Client(client_id()),
        NonInteractiveGrantKind::ClientCredentials,
        GrantedPermissions::from_authorization_details(narrowed_rar.clone()),
        audience(),
        ni_rar_access,
        now,
        access_exp,
    );
    assert_eq!(
        require_send(grants.issue_client_token(ni_rar_grant))
            .await
            .expect("issuing non-interactive RAR grant succeeds"),
        Creation::Created
    );
    match require_send(grants.resolve(ni_rar_access))
        .await
        .expect("resolving non-interactive RAR token succeeds")
    {
        TokenLookup::Active(record) => {
            assert!(record.scopes().is_empty());
            assert_eq!(record.authorization_details(), Some(&narrowed_rar));
            assert_eq!(record.auth_time(), None);
            assert_eq!(record.auth_strength(), None);
        }
        other => {
            panic!("expected TokenLookup::Active for non-interactive RAR token, got {other:?}")
        }
    }
    require_send(grants.revoke(ni_rar_id))
        .await
        .expect("cleanup revoke succeeds");

    // 4. ClientIdentifier::MetadataUrl grant lifecycle and revoke_by_client.
    let cimd_target = cimd_client_identifier("grants-target");
    let cimd_sibling = cimd_client_identifier("grants-sibling");
    let cimd_g1 = deterministic_grant_id(0xb9, 1);
    let cimd_c1 = code(0xb9, 1);
    let cimd_r1 = token_hash(0xb9, 1);
    let cimd_a1 = token_hash(0xb9, 2);
    let cimd_consent = Consent::new(
        cimd_target.clone(),
        principal_id(),
        GrantedPermissions::try_new(scope(), Some(full_rar.clone()))
            .expect("non-empty scope and authorization_details"),
        audience(),
    );
    assert_eq!(
        require_send(grants.create(Grant::new(
            cimd_g1,
            cimd_consent,
            cimd_c1,
            binding(),
            now,
            at(now, 60_000),
        )))
        .await
        .expect("creating CIMD interactive grant succeeds"),
        Creation::Created
    );
    match require_send(grants.redeem(cimd_c1))
        .await
        .expect("redeeming CIMD grant succeeds")
    {
        Redemption::Open(redeemed) => {
            assert_eq!(redeemed.consent().client(), &cimd_target);
        }
        other => panic!("expected Redemption::Open for CIMD grant, got {other:?}"),
    }
    assert_eq!(
        require_send(grants.issue(
            cimd_g1,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(cimd_r1, refresh_exp)),
                cimd_a1,
                access_exp,
                now,
            ),
        ))
        .await
        .expect("issuing CIMD grant tokens succeeds"),
        Issuance::Issued
    );

    // Wrong MetadataUrl client must return ClientMismatch without burning cimd_r1.
    assert_eq!(
        require_send(grants.rotate(RotationRequest::new(
            cimd_r1,
            cimd_sibling.clone(),
            None,
            token_hash(0xb9, 3),
            token_hash(0xb9, 4),
            at(rotate_at, 300_000),
            rotate_at,
        )))
        .await
        .expect("rotating CIMD refresh token as wrong client answers without a fault"),
        Rotation::ClientMismatch(cimd_g1)
    );

    let cimd_g2 = deterministic_grant_id(0xb9, 2);
    let cimd_c2 = code(0xb9, 2);
    let cimd_r2 = token_hash(0xb9, 5);
    let cimd_a2 = token_hash(0xb9, 6);
    assert_eq!(
        require_send(grants.create(Grant::new(
            cimd_g2,
            Consent::new(
                cimd_sibling.clone(),
                principal_id(),
                permissions(),
                audience(),
            ),
            cimd_c2,
            binding(),
            now,
            at(now, 60_000),
        )))
        .await
        .expect("creating sibling CIMD grant succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(grants.redeem(cimd_c2))
            .await
            .expect("redeeming sibling CIMD grant succeeds"),
        Redemption::Open(_)
    ));
    assert_eq!(
        require_send(grants.issue(
            cimd_g2,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(cimd_r2, refresh_exp)),
                cimd_a2,
                access_exp,
                now,
            ),
        ))
        .await
        .expect("issuing sibling CIMD grant tokens succeeds"),
        Issuance::Issued
    );

    assert_eq!(
        require_send(grants.revoke_by_client(cimd_target.clone()))
            .await
            .expect("revoke_by_client for MetadataUrl answers without a fault"),
        1,
        "revoke_by_client must revoke the exact active grant count for a MetadataUrl client"
    );
    assert_eq!(
        require_send(grants.revoke_by_client(cimd_target.clone()))
            .await
            .expect("repeated revoke_by_client for MetadataUrl answers without a fault"),
        0,
        "repeated revoke_by_client for a MetadataUrl client must be idempotent"
    );
    assert_eq!(
        require_send(grants.resolve(cimd_a1))
            .await
            .expect("resolving revoked CIMD access token succeeds"),
        TokenLookup::Inactive {
            grant_id: cimd_g1,
            client: cimd_target,
            kind: TokenKind::Access,
        }
    );
    assert!(
        matches!(
            require_send(grants.resolve(cimd_a2))
                .await
                .expect("resolving sibling CIMD access token succeeds"),
            TokenLookup::Active(_)
        ),
        "revoke_by_client for one MetadataUrl must not affect a sibling MetadataUrl"
    );
    require_send(grants.revoke(cimd_g2))
        .await
        .expect("cleanup revoke succeeds");
}

/// Verifies `client_credentials` token issuance, duplicate refusal, resolution,
/// revocation, and DPoP key-binding across [`Grants`].
async fn grants_client_credentials_and_dpop(grants: &dyn Grants) {
    let now = Timestamp::from_millis(1_700_000_500_000);
    let access_exp = at(now, 300_000);
    let refresh_exp = at(now, 3_600_000);
    let jkt_1 = jwk_thumbprint(0x81);
    let jkt_2 = jwk_thumbprint(0x82);

    // 1. issue_client_token creation, duplicate rejection, resolve, and revoke.
    let svc_client_id = ClientId::parse("conformance-cc-service").expect("valid client id");
    let svc_client = ClientIdentifier::Registered(svc_client_id.clone());
    let svc_scopes = Scope::parse("billing:read").expect("valid scope");
    let svc_permissions =
        GrantedPermissions::from_scope(svc_scopes.clone()).expect("non-empty scope");
    let svc_audience =
        Audience::parse_single("https://billing.example.test").expect("valid audience");

    let bound_grant_id = deterministic_grant_id(0xd0, 1);
    let bound_access = token_hash(0xd0, 1);
    let bound_client_grant = ClientTokenGrant::new(
        bound_grant_id,
        svc_client_id.clone(),
        svc_permissions.clone(),
        svc_audience.clone(),
        bound_access,
        now,
        access_exp,
    )
    .with_dpop_jkt(Some(jkt_1.clone()));

    assert_eq!(
        require_send(grants.issue_client_token(bound_client_grant))
            .await
            .expect("issuing fresh client_credentials token answers without a fault"),
        Creation::Created
    );

    // Duplicate GrantId with fresh access TokenHash must be refused without inserting the token.
    let orphan_access = token_hash(0xd0, 2);
    assert_eq!(
        require_send(grants.issue_client_token(ClientTokenGrant::new(
            bound_grant_id,
            svc_client_id.clone(),
            svc_permissions.clone(),
            svc_audience.clone(),
            orphan_access,
            now,
            access_exp,
        )))
        .await
        .expect("duplicate GrantId answers without a fault"),
        Creation::Duplicate
    );
    assert_eq!(
        require_send(grants.resolve(orphan_access))
            .await
            .expect("resolve for rejected duplicate GrantId answers without a fault"),
        TokenLookup::Unknown,
        "a rejected duplicate GrantId must leave no orphan token digest"
    );

    // Fresh GrantId with duplicate access TokenHash must be refused without overwriting.
    let fresh_grant_id = deterministic_grant_id(0xd0, 3);
    assert_eq!(
        require_send(grants.issue_client_token(ClientTokenGrant::new(
            fresh_grant_id,
            svc_client_id.clone(),
            svc_permissions.clone(),
            svc_audience.clone(),
            bound_access,
            now,
            access_exp,
        )))
        .await
        .expect("duplicate access TokenHash answers without a fault"),
        Creation::Duplicate
    );

    match require_send(grants.resolve(bound_access))
        .await
        .expect("resolve for active service token answers without a fault")
    {
        TokenLookup::Active(record) => {
            assert_eq!(record.grant_id(), &bound_grant_id);
            assert_eq!(record.client(), &svc_client);
            assert_eq!(
                record.subject(),
                &TokenSubject::Client(svc_client_id.clone())
            );
            assert_eq!(record.scopes(), &svc_scopes);
            assert_eq!(record.audience(), &svc_audience);
            assert_eq!(record.kind(), TokenKind::Access);
            assert_eq!(record.grant_kind(), GrantKind::ClientCredentials);
            assert_eq!(record.issued_at(), now);
            assert_eq!(record.expires_at(), access_exp);
            assert_eq!(record.dpop_jkt(), Some(&jkt_1));
        }
        other => panic!("expected TokenLookup::Active for service token, got {other:?}"),
    }

    require_send(grants.revoke(bound_grant_id))
        .await
        .expect("revoking service grant succeeds");
    assert_eq!(
        require_send(grants.resolve(bound_access))
            .await
            .expect("resolve after revoke answers without a fault"),
        TokenLookup::Inactive {
            grant_id: bound_grant_id,
            client: svc_client,
            kind: TokenKind::Access,
        },
        "revoking a client_credentials grant must flip resolve to Inactive immediately"
    );

    // Unbound client_credentials token (dpop_jkt = None) also round-trips cleanly.
    let unbound_grant_id = deterministic_grant_id(0xd0, 4);
    let unbound_access = token_hash(0xd0, 4);
    assert_eq!(
        require_send(grants.issue_client_token(ClientTokenGrant::new(
            unbound_grant_id,
            svc_client_id.clone(),
            svc_permissions,
            svc_audience,
            unbound_access,
            now,
            access_exp,
        )))
        .await
        .expect("issuing unbound client_credentials token succeeds"),
        Creation::Created
    );
    match require_send(grants.resolve(unbound_access))
        .await
        .expect("resolve for unbound service token answers without a fault")
    {
        TokenLookup::Active(record) => {
            assert_eq!(record.grant_kind(), GrantKind::ClientCredentials);
            assert_eq!(record.subject(), &TokenSubject::Client(svc_client_id));
            assert_eq!(record.dpop_jkt(), None);
        }
        other => panic!("expected TokenLookup::Active for unbound service token, got {other:?}"),
    }
    require_send(grants.revoke(unbound_grant_id))
        .await
        .expect("cleanup revoke succeeds");

    // 2. DPoP key binding on authorization-code grants and public-client refresh rotation.
    let pub_grant_id = deterministic_grant_id(0xd4, 1);
    let pub_code = code(0xd4, 1);
    let pub_grant = Grant::new(
        pub_grant_id,
        consent(),
        pub_code,
        binding().with_dpop_jkt(Some(jkt_1.clone())),
        now,
        at(now, 60_000),
    );
    assert_eq!(
        require_send(grants.create(pub_grant))
            .await
            .expect("creating DPoP-bound grant succeeds"),
        Creation::Created
    );
    match require_send(grants.redeem(pub_code))
        .await
        .expect("redeeming DPoP-bound code answers without a fault")
    {
        Redemption::Open(redeemed) => {
            assert_eq!(
                redeemed.binding().dpop_jkt(),
                Some(&jkt_1),
                "redeem must preserve CodeBinding::dpop_jkt"
            );
        }
        other => panic!("expected Redemption::Open, got {other:?}"),
    }

    let pub_r0 = token_hash(0xd5, 1);
    let pub_a0 = token_hash(0xd5, 2);
    assert_eq!(
        require_send(
            grants.issue(
                pub_grant_id,
                IssuedTokens::new(
                    Some(
                        IssuedRefreshToken::new(pub_r0, refresh_exp)
                            .with_dpop_jkt(Some(jkt_1.clone())),
                    ),
                    pub_a0,
                    access_exp,
                    now,
                )
                .with_access_dpop_jkt(Some(jkt_1.clone())),
            )
        )
        .await
        .expect("issuing DPoP-bound public tokens succeeds"),
        Issuance::Issued
    );

    match require_send(grants.resolve(pub_a0))
        .await
        .expect("resolving DPoP access token answers without a fault")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(rec.kind(), TokenKind::Access);
            assert_eq!(rec.grant_kind(), GrantKind::AuthorizationCode);
            assert_eq!(rec.dpop_jkt(), Some(&jkt_1));
        }
        other => panic!("expected Active access token, got {other:?}"),
    }
    match require_send(grants.resolve(pub_r0))
        .await
        .expect("resolving DPoP refresh token answers without a fault")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(rec.kind(), TokenKind::Refresh);
            assert_eq!(rec.grant_kind(), GrantKind::AuthorizationCode);
            assert_eq!(rec.dpop_jkt(), Some(&jkt_1));
        }
        other => panic!("expected Active refresh token, got {other:?}"),
    }

    // Mismatched DPoP key must return DpopKeyMismatch without consuming or revoking pub_r0.
    let rotate_at = at(now, 10_000);
    let pub_r1 = token_hash(0xd5, 3);
    let pub_a1 = token_hash(0xd5, 4);
    assert_eq!(
        require_send(
            grants.rotate(
                RotationRequest::new(
                    pub_r0,
                    client_identifier(),
                    None,
                    pub_r1,
                    pub_a1,
                    at(rotate_at, 300_000),
                    rotate_at,
                )
                .with_presented_dpop_jkt(Some(jkt_2.clone()))
                .with_next_access_confirmation(Some(ConfirmationClaim::DpopJkt(jkt_2.clone()))),
            )
        )
        .await
        .expect("rotating with mismatched DPoP key answers without a fault"),
        Rotation::DpopKeyMismatch(pub_grant_id),
        "wrong DPoP key on bound refresh token must return DpopKeyMismatch"
    );

    // Missing DPoP key must also return DpopKeyMismatch without consuming or revoking pub_r0.
    assert_eq!(
        require_send(grants.rotate(RotationRequest::new(
            pub_r0,
            client_identifier(),
            None,
            pub_r1,
            pub_a1,
            at(rotate_at, 300_000),
            rotate_at,
        )))
        .await
        .expect("rotating without DPoP proof answers without a fault"),
        Rotation::DpopKeyMismatch(pub_grant_id),
        "missing DPoP proof on bound refresh token must return DpopKeyMismatch"
    );
    assert!(
        matches!(
            require_send(grants.resolve(pub_r0))
                .await
                .expect("resolve after DpopKeyMismatch succeeds"),
            TokenLookup::Active(_)
        ),
        "DpopKeyMismatch must leave the active refresh token untouched"
    );

    // Matching DPoP key succeeds and propagates dpop_jkt onto the next refresh and access tokens.
    assert!(
        matches!(
            require_send(
                grants.rotate(
                    RotationRequest::new(
                        pub_r0,
                        client_identifier(),
                        None,
                        pub_r1,
                        pub_a1,
                        at(rotate_at, 300_000),
                        rotate_at,
                    )
                    .with_presented_dpop_jkt(Some(jkt_1.clone()))
                    .with_next_access_confirmation(Some(ConfirmationClaim::DpopJkt(jkt_1.clone()))),
                )
            )
            .await
            .expect("rotating with matching DPoP key succeeds"),
            Rotation::Rotated(ref rotated) if rotated.generation() == 1
        ),
        "matching DPoP key must rotate generation 0 to 1"
    );
    match require_send(grants.resolve(pub_r1))
        .await
        .expect("resolving rotated refresh token succeeds")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(rec.kind(), TokenKind::Refresh);
            assert_eq!(
                rec.dpop_jkt(),
                Some(&jkt_1),
                "rotated public refresh token must inherit the bound DPoP key"
            );
        }
        other => panic!("expected Active rotated refresh token, got {other:?}"),
    }
    match require_send(grants.resolve(pub_a1))
        .await
        .expect("resolving rotated access token succeeds")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(rec.kind(), TokenKind::Access);
            assert_eq!(rec.dpop_jkt(), Some(&jkt_1));
        }
        other => panic!("expected Active rotated access token, got {other:?}"),
    }
    require_send(grants.revoke(pub_grant_id))
        .await
        .expect("cleanup revoke succeeds");

    // 3. Confidential client with unbound refresh token rotates to a fresh DPoP access key freely.
    let conf_grant_id = deterministic_grant_id(0xd6, 1);
    let conf_code = code(0xd6, 1);
    let conf_grant = Grant::new(
        conf_grant_id,
        consent(),
        conf_code,
        binding(),
        now,
        at(now, 60_000),
    );
    assert_eq!(
        require_send(grants.create(conf_grant))
            .await
            .expect("creating confidential grant succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(grants.redeem(conf_code))
            .await
            .expect("redeeming confidential code succeeds"),
        Redemption::Open(_)
    ));

    let conf_r0 = token_hash(0xd7, 1);
    let conf_a0 = token_hash(0xd7, 2);
    assert_eq!(
        require_send(
            grants.issue(
                conf_grant_id,
                IssuedTokens::new(
                    Some(IssuedRefreshToken::new(conf_r0, refresh_exp)),
                    conf_a0,
                    access_exp,
                    now,
                )
                .with_access_dpop_jkt(Some(jkt_1)),
            )
        )
        .await
        .expect("issuing confidential DPoP access token with unbound refresh token succeeds"),
        Issuance::Issued
    );
    match require_send(grants.resolve(conf_r0))
        .await
        .expect("resolving confidential refresh token succeeds")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(
                rec.dpop_jkt(),
                None,
                "confidential refresh token must remain unbound"
            );
        }
        other => panic!("expected Active confidential refresh token, got {other:?}"),
    }

    let conf_r1 = token_hash(0xd7, 3);
    let conf_a1 = token_hash(0xd7, 4);
    assert!(
        matches!(
            require_send(
                grants.rotate(
                    RotationRequest::new(
                        conf_r0,
                        client_identifier(),
                        None,
                        conf_r1,
                        conf_a1,
                        at(rotate_at, 300_000),
                        rotate_at,
                    )
                    .with_presented_dpop_jkt(Some(jkt_2.clone()))
                    .with_next_access_confirmation(Some(ConfirmationClaim::DpopJkt(jkt_2.clone()))),
                )
            )
            .await
            .expect("rotating unbound confidential refresh token with new DPoP key succeeds"),
            Rotation::Rotated(ref rotated) if rotated.generation() == 1
        ),
        "unbound confidential refresh token must accept a rotated DPoP access key"
    );
    match require_send(grants.resolve(conf_r1))
        .await
        .expect("resolving rotated confidential refresh token succeeds")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(
                rec.dpop_jkt(),
                None,
                "rotated confidential refresh token must stay unbound"
            );
        }
        other => panic!("expected Active rotated confidential refresh token, got {other:?}"),
    }
    match require_send(grants.resolve(conf_a1))
        .await
        .expect("resolving rotated confidential access token succeeds")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(
                rec.dpop_jkt(),
                Some(&jkt_2),
                "rotated confidential access token must carry the newly presented DPoP key"
            );
        }
        other => panic!("expected Active rotated confidential access token, got {other:?}"),
    }
    require_send(grants.revoke(conf_grant_id))
        .await
        .expect("cleanup revoke succeeds");
}

/// Verifies [`Grants::revoke_by_client`], RFC 8707 narrowed access audiences,
/// RFC 8705 section 4 certificate-bound refresh rotation, and non-interactive
/// `token_exchange` / `jwt_bearer` grants carrying [`ActorChain`] and
/// [`TokenSubject::Federated`].
async fn grants_nhi_mtls_and_revoke_by_client(grants: &dyn Grants) {
    let runtime = Handle::current();
    let now = Timestamp::from_millis(1_700_000_700_000);
    let access_exp = at(now, 300_000);
    let refresh_exp = at(now, 3_600_000);

    let cert_a = CertThumbprint::from_bytes([0xa1; 32]);
    let cert_b = CertThumbprint::from_bytes([0xb2; 32]);

    // 1. RFC 8707 narrowed access audience + RFC 8705 section 4 mTLS refresh binding.
    let multi_aud = Audience::parse(&["https://api.example.test", "https://orders.example.test"])
        .expect("valid multi audience");
    let narrow_api = Audience::parse_single("https://api.example.test").expect("valid audience");
    let narrow_orders =
        Audience::parse_single("https://orders.example.test").expect("valid audience");
    let outside_aud = Audience::parse_single("https://admin.example.test").expect("valid audience");

    let mtls_grant_id = deterministic_grant_id(0xf0, 1);
    let mtls_code = code(0xf0, 1);
    let mtls_consent = Consent::new(
        client_identifier(),
        principal_id(),
        permissions(),
        multi_aud.clone(),
    );
    let mtls_grant = Grant::new(
        mtls_grant_id,
        mtls_consent,
        mtls_code,
        binding(),
        now,
        at(now, 60_000),
    );
    assert_eq!(
        require_send(grants.create(mtls_grant))
            .await
            .expect("creating mTLS grant succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(grants.redeem(mtls_code))
            .await
            .expect("redeeming mTLS grant succeeds"),
        Redemption::Open(_)
    ));

    let mtls_r0 = token_hash(0xf0, 1);
    let mtls_a0 = token_hash(0xf0, 2);
    assert_eq!(
        require_send(
            grants.issue(
                mtls_grant_id,
                IssuedTokens::new(
                    Some(
                        IssuedRefreshToken::new(mtls_r0, refresh_exp)
                            .with_confirmation(Some(ConfirmationClaim::CertThumbprint(cert_a))),
                    ),
                    mtls_a0,
                    access_exp,
                    now,
                )
                .with_access_audience(Some(narrow_api.clone()))
                .with_access_confirmation(Some(ConfirmationClaim::CertThumbprint(cert_a))),
            )
        )
        .await
        .expect("issuing cert-bound tokens with narrowed audience succeeds"),
        Issuance::Issued
    );

    match require_send(grants.resolve(mtls_a0))
        .await
        .expect("resolving initial cert-bound access token succeeds")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(
                rec.audience(),
                &narrow_api,
                "initial access token must carry the narrowed RFC 8707 audience"
            );
            assert_eq!(
                rec.confirmation(),
                Some(&ConfirmationClaim::CertThumbprint(cert_a)),
                "initial access token must preserve cert thumbprint confirmation"
            );
        }
        other => panic!("expected Active cert-bound access token, got {other:?}"),
    }
    match require_send(grants.resolve(mtls_r0))
        .await
        .expect("resolving initial cert-bound refresh token succeeds")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(
                rec.audience(),
                &multi_aud,
                "refresh token must retain the full consented audience"
            );
            assert_eq!(
                rec.confirmation(),
                Some(&ConfirmationClaim::CertThumbprint(cert_a))
            );
        }
        other => panic!("expected Active cert-bound refresh token, got {other:?}"),
    }

    let rotate_at = at(now, 10_000);
    let mtls_r1 = token_hash(0xf0, 3);
    let mtls_a1 = token_hash(0xf0, 4);

    // Non-destructive AudienceExceeded check.
    assert_eq!(
        require_send(
            grants.rotate(
                RotationRequest::new(
                    mtls_r0,
                    client_identifier(),
                    None,
                    mtls_r1,
                    mtls_a1,
                    at(rotate_at, 300_000),
                    rotate_at,
                )
                .with_requested_audience(Some(outside_aud))
                .with_presented_cert_thumbprint(Some(cert_a))
                .with_next_access_confirmation(Some(ConfirmationClaim::CertThumbprint(cert_a))),
            )
        )
        .await
        .expect("rotating with outside audience answers without a fault"),
        Rotation::AudienceExceeded(mtls_grant_id),
        "requesting an audience outside the grant must return AudienceExceeded without burning r0"
    );

    // Non-destructive CertThumbprintMismatch checks (wrong cert and missing cert).
    assert_eq!(
        require_send(
            grants.rotate(
                RotationRequest::new(
                    mtls_r0,
                    client_identifier(),
                    None,
                    mtls_r1,
                    mtls_a1,
                    at(rotate_at, 300_000),
                    rotate_at,
                )
                .with_presented_cert_thumbprint(Some(cert_b))
                .with_next_access_confirmation(Some(ConfirmationClaim::CertThumbprint(cert_b))),
            )
        )
        .await
        .expect("rotating with wrong certificate answers without a fault"),
        Rotation::CertThumbprintMismatch(mtls_grant_id),
        "mismatched client certificate must return CertThumbprintMismatch without burning r0"
    );
    assert_eq!(
        require_send(grants.rotate(RotationRequest::new(
            mtls_r0,
            client_identifier(),
            None,
            mtls_r1,
            mtls_a1,
            at(rotate_at, 300_000),
            rotate_at,
        )))
        .await
        .expect("rotating without client certificate answers without a fault"),
        Rotation::CertThumbprintMismatch(mtls_grant_id),
        "missing client certificate on cert-bound refresh token must return CertThumbprintMismatch"
    );

    // Valid rotation with narrowed subset audience and matching certificate.
    assert!(
        matches!(
            require_send(
                grants.rotate(
                    RotationRequest::new(
                        mtls_r0,
                        client_identifier(),
                        None,
                        mtls_r1,
                        mtls_a1,
                        at(rotate_at, 300_000),
                        rotate_at,
                    )
                    .with_requested_audience(Some(narrow_orders.clone()))
                    .with_presented_cert_thumbprint(Some(cert_a))
                    .with_next_access_confirmation(Some(ConfirmationClaim::CertThumbprint(cert_a))),
                )
            )
            .await
            .expect("rotating with matching cert and subset audience succeeds"),
            Rotation::Rotated(ref rotated) if rotated.generation() == 1
        ),
        "matching certificate and subset audience must rotate cleanly"
    );
    match require_send(grants.resolve(mtls_a1))
        .await
        .expect("resolving rotated access token succeeds")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(rec.audience(), &narrow_orders);
            assert_eq!(
                rec.confirmation(),
                Some(&ConfirmationClaim::CertThumbprint(cert_a))
            );
        }
        other => panic!("expected Active rotated cert-bound access token, got {other:?}"),
    }
    match require_send(grants.resolve(mtls_r1))
        .await
        .expect("resolving rotated refresh token succeeds")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(
                rec.confirmation(),
                Some(&ConfirmationClaim::CertThumbprint(cert_a)),
                "rotated cert-bound refresh token must inherit the certificate thumbprint"
            );
        }
        other => panic!("expected Active rotated cert-bound refresh token, got {other:?}"),
    }
    require_send(grants.revoke(mtls_grant_id))
        .await
        .expect("cleanup revoke succeeds");

    // 2. Non-interactive TokenExchange (with ActorChain + FederatedSubject +
    //    CertThumbprint) and JwtBearer round-trip.
    let target_client_id = ClientId::parse("conformance-nhi-target").expect("valid client id");
    let target_client = ClientIdentifier::Registered(target_client_id.clone());
    let sibling_client_id = ClientId::parse("conformance-nhi-sibling").expect("valid client id");
    let fed_subject =
        FederatedSubject::parse("system:serviceaccount:prod:checkout").expect("valid subject");
    let actors = ActorChain::new(vec![
        ActorClaim::new(
            "spiffe://cluster.local/ns/prod/sa/gateway",
            Some(target_client.clone()),
        )
        .expect("valid outer actor"),
        ActorClaim::new("spiffe://cluster.local/ns/prod/sa/frontend", None)
            .expect("valid inner actor"),
    ])
    .expect("valid depth-2 actor chain");

    let tx_grant_id = deterministic_grant_id(0xf1, 1);
    let tx_access = token_hash(0xf1, 1);
    let tx_grant = ClientTokenGrant::new_non_interactive(
        tx_grant_id,
        target_client.clone(),
        TokenSubject::Federated(fed_subject.clone()),
        NonInteractiveGrantKind::TokenExchange,
        permissions(),
        narrow_api.clone(),
        tx_access,
        now,
        access_exp,
    )
    .with_confirmation(Some(ConfirmationClaim::CertThumbprint(cert_a)))
    .with_actor_chain(Some(actors.clone()));

    assert_eq!(
        require_send(grants.issue_client_token(tx_grant))
            .await
            .expect("issuing token_exchange grant succeeds"),
        Creation::Created
    );
    match require_send(grants.resolve(tx_access))
        .await
        .expect("resolving token_exchange access token succeeds")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(rec.grant_kind(), GrantKind::TokenExchange);
            assert_eq!(rec.subject(), &TokenSubject::Federated(fed_subject.clone()));
            assert_eq!(
                rec.confirmation(),
                Some(&ConfirmationClaim::CertThumbprint(cert_a))
            );
            assert_eq!(rec.actor_chain(), Some(&actors));
        }
        other => panic!("expected Active token_exchange access token, got {other:?}"),
    }

    let jb_grant_id = deterministic_grant_id(0xf1, 2);
    let jb_access = token_hash(0xf1, 2);
    let jb_grant = ClientTokenGrant::new_non_interactive(
        jb_grant_id,
        target_client.clone(),
        TokenSubject::Federated(fed_subject.clone()),
        NonInteractiveGrantKind::JwtBearer,
        permissions(),
        narrow_api.clone(),
        jb_access,
        now,
        access_exp,
    );
    assert_eq!(
        require_send(grants.issue_client_token(jb_grant))
            .await
            .expect("issuing jwt_bearer grant succeeds"),
        Creation::Created
    );
    match require_send(grants.resolve(jb_access))
        .await
        .expect("resolving jwt_bearer access token succeeds")
    {
        TokenLookup::Active(rec) => {
            assert_eq!(rec.grant_kind(), GrantKind::JwtBearer);
            assert_eq!(rec.subject(), &TokenSubject::Federated(fed_subject));
            assert_eq!(rec.actor_chain(), None);
        }
        other => panic!("expected Active jwt_bearer access token, got {other:?}"),
    }

    let sibling_grant_id = deterministic_grant_id(0xf1, 3);
    let sibling_access = token_hash(0xf1, 3);
    assert_eq!(
        require_send(grants.issue_client_token(ClientTokenGrant::new(
            sibling_grant_id,
            sibling_client_id,
            permissions(),
            narrow_api.clone(),
            sibling_access,
            now,
            access_exp,
        )))
        .await
        .expect("issuing sibling grant succeeds"),
        Creation::Created
    );

    // 3. Grants::revoke_by_client revokes target_client atomically, leaves
    //    sibling_client untouched, and is idempotent on repeat calls.
    assert_eq!(
        require_send(grants.revoke_by_client(target_client.clone()))
            .await
            .expect("revoke_by_client answers without a fault"),
        2,
        "revoke_by_client must return the exact number of active grants revoked for target_client"
    );
    assert_eq!(
        require_send(grants.revoke_by_client(target_client))
            .await
            .expect("idempotent second revoke_by_client answers without a fault"),
        0,
        "second revoke_by_client must be idempotent and return 0"
    );
    for revoked_token in [tx_access, jb_access] {
        assert!(
            matches!(
                require_send(grants.resolve(revoked_token))
                    .await
                    .expect("resolve after revoke_by_client succeeds"),
                TokenLookup::Inactive { .. }
            ),
            "every token owned by target_client must resolve as Inactive"
        );
    }
    assert!(
        matches!(
            require_send(grants.resolve(sibling_access))
                .await
                .expect("resolve for sibling_client succeeds"),
            TokenLookup::Active(_)
        ),
        "revoke_by_client must never affect another client's active grants"
    );
    require_send(grants.revoke(sibling_grant_id))
        .await
        .expect("cleanup revoke succeeds");

    // 4. Six-caller concurrent barrier race on revoke_by_client: total sum
    //    across all callers equals the exact number of active grants (3).
    let race_client_id = ClientId::parse("conformance-nhi-revoke-race").expect("valid client id");
    let race_client = ClientIdentifier::Registered(race_client_id.clone());
    for idx in 0..3_u32 {
        assert_eq!(
            require_send(grants.issue_client_token(ClientTokenGrant::new(
                deterministic_grant_id(0xf2, idx),
                race_client_id.clone(),
                permissions(),
                narrow_api.clone(),
                token_hash(0xf2, idx),
                now,
                access_exp,
            )))
            .await
            .expect("issuing race grant succeeds"),
            Creation::Created
        );
    }
    let barrier = Barrier::new(CALLERS);
    let mut total_revoked = 0_u64;
    std::thread::scope(|scope| {
        let mut threads = Vec::with_capacity(CALLERS);
        for _ in 0..CALLERS {
            let runtime = &runtime;
            let barrier = &barrier;
            let cid = race_client.clone();
            threads.push(scope.spawn(move || {
                barrier.wait();
                runtime
                    .block_on(require_send(grants.revoke_by_client(cid)))
                    .expect("concurrent revoke_by_client answers without a fault")
            }));
        }
        for thread in threads {
            total_revoked += thread
                .join()
                .expect("revoke_by_client race caller completes");
        }
    });
    assert_eq!(
        total_revoked, 3,
        "concurrent revoke_by_client callers must observe each revoked grant at most once"
    );
    let _ = target_client_id;
}

/// Verifies atomic [`Grants::revoke_by_principal`] across interactive grants,
/// open authorization codes, and non-interactive [`ClientTokenGrant`] records
/// carrying [`TokenSubject::Principal`], alongside isolation, idempotency, and
/// multi-threaded contention races.
async fn grants_revoke_by_principal(grants: &dyn Grants) {
    let runtime = Handle::current();
    let now = Timestamp::from_millis(70_000);
    let access_exp = at(now, 300_000);
    let refresh_exp = at(now, 3_600_000);
    let narrow_api = audience();

    let target_principal =
        PrincipalId::parse("conformance-revoke-principal-target").expect("valid principal id");
    let sibling_principal =
        PrincipalId::parse("conformance-revoke-principal-sibling").expect("valid principal id");

    // 1. Two redeemed interactive grants with active access and refresh tokens
    //    for target_principal.
    let target_g1 = deterministic_grant_id(0xf3, 1);
    let target_c1 = code(0xf3, 1);
    let target_r1 = token_hash(0xf3, 1);
    let target_a1 = token_hash(0xf3, 2);
    assert_eq!(
        require_send(grants.create(Grant::new(
            target_g1,
            Consent::new(
                client_identifier(),
                target_principal.clone(),
                permissions(),
                narrow_api.clone(),
            ),
            target_c1,
            binding(),
            now,
            at(now, 60_000),
        )))
        .await
        .expect("creating first target interactive grant succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(grants.redeem(target_c1))
            .await
            .expect("redeeming first target interactive grant succeeds"),
        Redemption::Open(_)
    ));
    assert_eq!(
        require_send(grants.issue(
            target_g1,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(target_r1, refresh_exp)),
                target_a1,
                access_exp,
                now,
            ),
        ))
        .await
        .expect("issuing first target interactive tokens succeeds"),
        Issuance::Issued
    );

    let target_g2 = deterministic_grant_id(0xf3, 2);
    let target_c2 = code(0xf3, 2);
    let target_r2 = token_hash(0xf3, 3);
    let target_a2 = token_hash(0xf3, 4);
    assert_eq!(
        require_send(grants.create(Grant::new(
            target_g2,
            Consent::new(
                client_identifier(),
                target_principal.clone(),
                permissions(),
                narrow_api.clone(),
            ),
            target_c2,
            binding(),
            now,
            at(now, 60_000),
        )))
        .await
        .expect("creating second target interactive grant succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(grants.redeem(target_c2))
            .await
            .expect("redeeming second target interactive grant succeeds"),
        Redemption::Open(_)
    ));
    assert_eq!(
        require_send(grants.issue(
            target_g2,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(target_r2, refresh_exp)),
                target_a2,
                access_exp,
                now,
            ),
        ))
        .await
        .expect("issuing second target interactive tokens succeeds"),
        Issuance::Issued
    );

    // 2. One open (unredeemed) interactive grant for target_principal.
    let target_open_id = deterministic_grant_id(0xf3, 3);
    let target_open_code = code(0xf3, 3);
    assert_eq!(
        require_send(grants.create(Grant::new(
            target_open_id,
            Consent::new(
                client_identifier(),
                target_principal.clone(),
                permissions(),
                narrow_api.clone(),
            ),
            target_open_code,
            binding(),
            now,
            at(now, 60_000),
        )))
        .await
        .expect("creating open target interactive grant succeeds"),
        Creation::Created
    );

    // 3. One non-interactive ClientTokenGrant bound to TokenSubject::Principal
    //    for target_principal (such as an RFC 8693 token exchange).
    let target_ni_id = deterministic_grant_id(0xf3, 4);
    let target_ni_a = token_hash(0xf3, 5);
    assert_eq!(
        require_send(
            grants.issue_client_token(ClientTokenGrant::new_non_interactive(
                target_ni_id,
                client_identifier(),
                TokenSubject::Principal(target_principal.clone()),
                NonInteractiveGrantKind::TokenExchange,
                permissions(),
                narrow_api.clone(),
                target_ni_a,
                now,
                access_exp,
            ))
        )
        .await
        .expect("issuing target principal non-interactive grant succeeds"),
        Creation::Created
    );

    // 4. Sibling principal interactive and non-interactive grants plus a
    //    client-subject grant must remain completely untouched.
    let sibling_g = deterministic_grant_id(0xf4, 1);
    let sibling_c = code(0xf4, 1);
    let sibling_r = token_hash(0xf4, 1);
    let sibling_a = token_hash(0xf4, 2);
    assert_eq!(
        require_send(grants.create(Grant::new(
            sibling_g,
            Consent::new(
                client_identifier(),
                sibling_principal.clone(),
                permissions(),
                narrow_api.clone(),
            ),
            sibling_c,
            binding(),
            now,
            at(now, 60_000),
        )))
        .await
        .expect("creating sibling interactive grant succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(grants.redeem(sibling_c))
            .await
            .expect("redeeming sibling interactive grant succeeds"),
        Redemption::Open(_)
    ));
    assert_eq!(
        require_send(grants.issue(
            sibling_g,
            IssuedTokens::new(
                Some(IssuedRefreshToken::new(sibling_r, refresh_exp)),
                sibling_a,
                access_exp,
                now,
            ),
        ))
        .await
        .expect("issuing sibling interactive tokens succeeds"),
        Issuance::Issued
    );

    let sibling_ni_id = deterministic_grant_id(0xf4, 2);
    let sibling_ni_a = token_hash(0xf4, 3);
    assert_eq!(
        require_send(
            grants.issue_client_token(ClientTokenGrant::new_non_interactive(
                sibling_ni_id,
                client_identifier(),
                TokenSubject::Principal(sibling_principal),
                NonInteractiveGrantKind::TokenExchange,
                permissions(),
                narrow_api.clone(),
                sibling_ni_a,
                now,
                access_exp,
            ))
        )
        .await
        .expect("issuing sibling non-interactive grant succeeds"),
        Creation::Created
    );

    let client_only_id = deterministic_grant_id(0xf4, 3);
    let client_only_a = token_hash(0xf4, 4);
    assert_eq!(
        require_send(grants.issue_client_token(ClientTokenGrant::new(
            client_only_id,
            client_id(),
            permissions(),
            narrow_api.clone(),
            client_only_a,
            now,
            access_exp,
        )))
        .await
        .expect("issuing client-subject grant succeeds"),
        Creation::Created
    );

    // 5. Revoke all active grants for target_principal atomically and verify
    //    idempotency on a repeated call.
    assert_eq!(
        require_send(grants.revoke_by_principal(target_principal.clone()))
            .await
            .expect("revoke_by_principal answers without a fault"),
        4,
        "revoke_by_principal must return the exact count of newly revoked active grants"
    );
    assert_eq!(
        require_send(grants.revoke_by_principal(target_principal))
            .await
            .expect("idempotent second revoke_by_principal answers without a fault"),
        0,
        "a second revoke_by_principal call must be idempotent and return 0"
    );

    // 6. Every revoked access and refresh token resolves as Inactive, every
    //    revoked refresh token fails rotation, and open codes refuse redemption.
    for revoked_token in [target_a1, target_r1, target_a2, target_r2, target_ni_a] {
        assert!(
            matches!(
                require_send(grants.resolve(revoked_token))
                    .await
                    .expect("resolve after revoke_by_principal answers without a fault"),
                TokenLookup::Inactive { .. }
            ),
            "every token owned by target_principal must resolve as Inactive"
        );
    }
    for (idx, revoked_refresh) in [target_r1, target_r2].into_iter().enumerate() {
        let slot = u32::try_from(idx).expect("small index");
        assert_eq!(
            require_send(grants.rotate(RotationRequest::new(
                revoked_refresh,
                client_identifier(),
                None,
                token_hash(0xf5, slot),
                token_hash(0xf5, slot + 10),
                at(now, 600_000),
                at(now, 1_000),
            )))
            .await
            .expect("rotating a revoked refresh token answers without a fault"),
            Rotation::Unknown,
            "a refresh token revoked by revoke_by_principal must fail rotation"
        );
    }
    assert_eq!(
        require_send(grants.redeem(target_open_code))
            .await
            .expect("redeeming an open grant after revoke_by_principal answers without a fault"),
        Redemption::Unknown,
        "an open authorization code revoked by revoke_by_principal must report Redemption::Unknown"
    );

    // 7. Sibling principal grants and client-subject grants stay Active.
    for active_token in [sibling_a, sibling_r, sibling_ni_a, client_only_a] {
        assert!(
            matches!(
                require_send(grants.resolve(active_token))
                    .await
                    .expect("resolve for unaffected grant answers without a fault"),
                TokenLookup::Active(_)
            ),
            "revoke_by_principal must never affect another principal or client-subject grant"
        );
    }
    for cleanup_id in [sibling_g, sibling_ni_id, client_only_id] {
        require_send(grants.revoke(cleanup_id))
            .await
            .expect("cleanup revoke succeeds");
    }

    // 8. Six-caller concurrent barrier race on revoke_by_principal: total sum
    //    across all callers equals the exact number of active grants (3).
    let race_principal =
        PrincipalId::parse("conformance-revoke-principal-race").expect("valid principal id");
    for idx in 0..2_u32 {
        assert_eq!(
            require_send(grants.create(Grant::new(
                deterministic_grant_id(0xf6, idx),
                Consent::new(
                    client_identifier(),
                    race_principal.clone(),
                    permissions(),
                    narrow_api.clone(),
                ),
                code(0xf6, idx),
                binding(),
                now,
                at(now, 60_000),
            )))
            .await
            .expect("creating race interactive grant succeeds"),
            Creation::Created
        );
    }
    assert_eq!(
        require_send(
            grants.issue_client_token(ClientTokenGrant::new_non_interactive(
                deterministic_grant_id(0xf6, 2),
                client_identifier(),
                TokenSubject::Principal(race_principal.clone()),
                NonInteractiveGrantKind::TokenExchange,
                permissions(),
                narrow_api,
                token_hash(0xf6, 2),
                now,
                access_exp,
            ))
        )
        .await
        .expect("issuing race non-interactive grant succeeds"),
        Creation::Created
    );
    let barrier = Barrier::new(CALLERS);
    let mut total_revoked = 0_u64;
    std::thread::scope(|scope| {
        let mut threads = Vec::with_capacity(CALLERS);
        for _ in 0..CALLERS {
            let runtime = &runtime;
            let barrier = &barrier;
            let pid = race_principal.clone();
            threads.push(scope.spawn(move || {
                barrier.wait();
                runtime
                    .block_on(require_send(grants.revoke_by_principal(pid)))
                    .expect("concurrent revoke_by_principal answers without a fault")
            }));
        }
        for thread in threads {
            total_revoked += thread
                .join()
                .expect("revoke_by_principal race caller completes");
        }
    });
    assert_eq!(
        total_revoked, 3,
        "concurrent revoke_by_principal callers must observe each revoked grant at most once"
    );
}
