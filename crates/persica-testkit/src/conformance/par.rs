//! Conformance suite for [`ParStore`].

use std::sync::Barrier;

use carozo::{
    Acr, Audience, Challenge, ClientId, ClientIdentifier, ClientState, Creation, MaxAge, Nonce,
    ParLookup, ParStore, PromptSet, PushedAuthorization, Redirect, Scope, Timestamp,
};
use tokio::runtime::Handle;

use super::helpers::{
    CALLERS, SCOPE, at, authorization_details, before, cimd_client_identifier, jwk_thumbprint,
    par_handle_hash, require_send,
};
use super::lazy::par_store_lazy_future;

/// Asserts the contract of a [`ParStore`] capability.
///
/// This suite verifies `store_par` duplicate refusal without overwrite,
/// `consume_par` field preservation across every [`PushedAuthorization`]
/// member (including `required_acr`, `authorization_details`, empty [`Scope`]
/// paired with `authorization_details`, and [`ClientIdentifier::MetadataUrl`]
/// handles), single-use consumption, exclusive expiration (`now >= expires_at`),
/// explicit `now` expiry sweep on write, wrong-client refusal without mutating
/// the rightful client's live handle, a six-caller concurrent barrier race on
/// `consume_par`, and lazy-future deferral.
///
/// # Security Invariant
///
/// All pushed request handles enter storage strictly as one-way
/// [`carozo::ParHandleHash`] digests, and every deadline is supplied explicitly without
/// reading a wall clock.
///
/// # Panics
///
/// Panics when the store reports an unexpected fault or violates any PAR
/// single-use, client-binding, expiration, expiry-sweep, or lazy-future
/// invariant.
pub async fn par_store(store: &dyn ParStore, now: Timestamp) {
    let runtime = Handle::current();
    let expires = at(now, 60_000);

    let client_a = ClientIdentifier::Registered(
        ClientId::parse("conformance-par-client-a").expect("valid client id"),
    );
    let client_b = ClientIdentifier::Registered(
        ClientId::parse("conformance-par-client-b").expect("valid client id"),
    );
    let redirect = Redirect::parse_stored("https://par-client.example/callback")
        .expect("valid stored redirect");
    let scopes = Scope::parse("openid profile conformance:read").expect("valid scope");
    let challenge = Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        .expect("valid PKCE challenge");
    let state = ClientState::parse("par-state-alpha-1").expect("valid state");
    let nonce = Nonce::parse("par-nonce-alpha-1").expect("valid nonce");
    let prompt = PromptSet::parse("login consent").expect("valid prompt set");
    let max_age = MaxAge::parse("300").expect("valid max_age");
    let jkt_a = jwk_thumbprint(0x41);
    let jkt_b = jwk_thumbprint(0x42);
    let requested_audience = Audience::parse(&["https://api.example.test/v1"])
        .expect("valid requested resource audience");
    let details = authorization_details();

    let original = PushedAuthorization::new(
        client_a.clone(),
        redirect.clone(),
        carozo::GrantedPermissions::try_new(scopes.clone(), Some(details.clone()))
            .expect("non-empty scope and authorization_details"),
        challenge.clone(),
    )
    .with_state(Some(state.clone()))
    .with_nonce(Some(nonce.clone()))
    .with_prompt(prompt)
    .with_max_age(Some(max_age))
    .with_required_acr(Some(Acr::Level2))
    .with_dpop_jkt(Some(jkt_a.clone()))
    .with_requested_audience(Some(requested_audience.clone()));

    let conflicting = PushedAuthorization::new(
        client_b.clone(),
        redirect.clone(),
        carozo::GrantedPermissions::from_scope(Scope::parse(SCOPE).expect("valid scope"))
            .expect("non-empty scope"),
        challenge.clone(),
    )
    .with_dpop_jkt(Some(jkt_b));

    // 1. store_par creation, duplicate refusal without overwrite, wrong-client isolation,
    //    and full field preservation on single-use consume_par.
    let handle_1 = par_handle_hash(0xc0, 1);
    assert_eq!(
        require_send(store.store_par(handle_1.clone(), original.clone(), now, expires))
            .await
            .expect("storing fresh PAR handle answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.store_par(handle_1.clone(), conflicting.clone(), now, expires))
            .await
            .expect("storing duplicate PAR handle answers without a fault"),
        Creation::Duplicate,
        "duplicate PAR handle must return Creation::Duplicate without overwriting"
    );

    assert_eq!(
        require_send(store.consume_par(handle_1.clone(), client_b.clone(), now))
            .await
            .expect("wrong-client consume_par answers without a fault"),
        ParLookup::Unknown,
        "consume_par for a different client_id must return Unknown"
    );

    match require_send(store.consume_par(handle_1.clone(), client_a.clone(), now))
        .await
        .expect("rightful-client consume_par answers without a fault")
    {
        ParLookup::Found(found) => {
            assert_eq!(
                *found, original,
                "wrong-client attempt must leave the rightful client's PAR payload intact"
            );
            assert_eq!(found.client(), &client_a);
            assert_eq!(found.redirect(), &redirect);
            assert_eq!(found.scopes(), &scopes);
            assert_eq!(found.authorization_details(), Some(&details));
            assert_eq!(found.required_acr(), Some(Acr::Level2));
            assert_eq!(found.challenge(), &challenge);
            assert_eq!(found.state(), Some(&state));
            assert_eq!(found.nonce(), Some(&nonce));
            assert_eq!(found.prompt(), prompt);
            assert_eq!(found.max_age(), Some(max_age));
            assert_eq!(found.dpop_jkt(), Some(&jkt_a));
            assert_eq!(found.requested_audience(), Some(&requested_audience));
        }
        other => panic!("expected ParLookup::Found for rightful client, got {other:?}"),
    }

    assert_eq!(
        require_send(store.consume_par(handle_1, client_a.clone(), now))
            .await
            .expect("second consume_par answers without a fault"),
        ParLookup::Unknown,
        "consuming a spent PAR handle a second time must return Unknown"
    );

    // 1b. Empty Scope with authorization_details and ClientIdentifier::MetadataUrl
    //     PAR handles preserve all fields and enforce exact client isolation.
    let cimd_a = cimd_client_identifier("par-agent-a");
    let cimd_b = cimd_client_identifier("par-agent-b");
    let rar_only_cimd = PushedAuthorization::new(
        cimd_a.clone(),
        redirect.clone(),
        carozo::GrantedPermissions::from_authorization_details(details.clone()),
        challenge.clone(),
    )
    .with_required_acr(Some(Acr::Level2));
    let cimd_handle = par_handle_hash(0xc3, 1);
    assert_eq!(
        require_send(store.store_par(cimd_handle.clone(), rar_only_cimd.clone(), now, expires))
            .await
            .expect("storing CIMD empty-scope RAR PAR handle answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.consume_par(cimd_handle.clone(), client_a.clone(), now))
            .await
            .expect(
                "registered client attempting to consume CIMD PAR handle answers without a fault"
            ),
        ParLookup::Unknown,
        "a registered client must not consume a MetadataUrl PAR handle"
    );
    assert_eq!(
        require_send(store.consume_par(cimd_handle.clone(), cimd_b, now))
            .await
            .expect("other MetadataUrl client attempting to consume CIMD PAR handle answers without a fault"),
        ParLookup::Unknown,
        "a different MetadataUrl client must not consume another MetadataUrl PAR handle"
    );
    match require_send(store.consume_par(cimd_handle.clone(), cimd_a.clone(), now))
        .await
        .expect("rightful CIMD client consume_par answers without a fault")
    {
        ParLookup::Found(found) => {
            assert_eq!(*found, rar_only_cimd);
            assert_eq!(found.client(), &cimd_a);
            assert!(found.scopes().is_empty());
            assert_eq!(found.authorization_details(), Some(&details));
            assert_eq!(found.required_acr(), Some(Acr::Level2));
        }
        other => panic!("expected ParLookup::Found for CIMD empty-scope RAR PAR, got {other:?}"),
    }
    assert_eq!(
        require_send(store.consume_par(cimd_handle, cimd_a, now))
            .await
            .expect("repeat CIMD consume_par answers without a fault"),
        ParLookup::Unknown
    );

    // 2. Exclusive expiration checks (now == expires_at and now > expires_at).
    let near_expiry = at(now, 10_000);
    let boundary_handle = par_handle_hash(0xc1, 1);
    let past_handle = par_handle_hash(0xc1, 2);

    assert_eq!(
        require_send(store.store_par(boundary_handle.clone(), original.clone(), now, near_expiry,))
            .await
            .expect("storing boundary PAR handle succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.consume_par(boundary_handle, client_a.clone(), near_expiry))
            .await
            .expect("consuming PAR handle at exact expiry answers without a fault"),
        ParLookup::Unknown,
        "PAR handle at now == expires_at must return Unknown"
    );

    assert_eq!(
        require_send(store.store_par(past_handle.clone(), original.clone(), now, near_expiry))
            .await
            .expect("storing past-expiring PAR handle succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.consume_par(past_handle, client_a.clone(), at(near_expiry, 1)))
            .await
            .expect("consuming PAR handle past expiry answers without a fault"),
        ParLookup::Unknown,
        "PAR handle at now > expires_at must return Unknown"
    );

    // 3. Explicit `now` expiry sweep on store_par with no intervening consume_par.
    let sweep_handle = par_handle_hash(0xc1, 3);
    assert_eq!(
        require_send(store.store_par(sweep_handle.clone(), original.clone(), now, near_expiry))
            .await
            .expect("storing sweep PAR handle succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.store_par(
            sweep_handle.clone(),
            conflicting.clone(),
            before(near_expiry, 1),
            expires,
        ))
        .await
        .expect("duplicate store_par before expiry answers without a fault"),
        Creation::Duplicate,
        "store_par must refuse replacing a live entry strictly before expiry"
    );
    assert_eq!(
        require_send(store.store_par(
            sweep_handle.clone(),
            conflicting.clone(),
            near_expiry,
            expires,
        ))
        .await
        .expect("store_par at exact expiry answers without a fault"),
        Creation::Created,
        "store_par must sweep an expired entry purely from the explicit now parameter"
    );
    match require_send(store.consume_par(sweep_handle, client_b, near_expiry))
        .await
        .expect("consuming swept PAR handle answers without a fault")
    {
        ParLookup::Found(found) => {
            assert_eq!(
                *found, conflicting,
                "consume_par must return the replacement PAR entry stored after expiry sweep"
            );
        }
        other => panic!("expected ParLookup::Found after expiry sweep, got {other:?}"),
    }

    // 4. Six-caller barrier race on consume_par: exactly 1 Found, 5 Unknown.
    for round in 0..4_u32 {
        let race_handle = par_handle_hash(0xc2, round);
        assert_eq!(
            require_send(store.store_par(race_handle.clone(), original.clone(), now, expires))
                .await
                .expect("storing PAR race handle succeeds"),
            Creation::Created
        );

        let barrier = Barrier::new(CALLERS);
        let mut found = 0_u32;
        let mut unknown = 0_u32;
        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for _ in 0..CALLERS {
                let runtime = &runtime;
                let barrier = &barrier;
                let handle = race_handle.clone();
                let cid = client_a.clone();
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.consume_par(handle, cid, now)))
                        .expect("concurrent consume_par answers without a fault")
                }));
            }
            for thread in threads {
                match thread.join().expect("PAR race caller completes") {
                    ParLookup::Found(pushed) => {
                        assert_eq!(
                            *pushed, original,
                            "round {round}: winning consume_par caller must receive exact payload"
                        );
                        found += 1;
                    }
                    ParLookup::Unknown => unknown += 1,
                    other => panic!("unexpected concurrent consume_par outcome: {other:?}"),
                }
            }
        });
        assert_eq!(
            (found, unknown),
            (1, CALLERS as u32 - 1),
            "round {round}: exactly one caller must consume the PAR handle and five must see Unknown"
        );
    }

    par_store_lazy_future(store, now, 0xe4).await;
}
