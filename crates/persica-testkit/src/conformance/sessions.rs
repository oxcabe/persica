//! Conformance suite for [`Sessions`].

use std::sync::Barrier;

use carozo::{
    Acr, AdmissionRequest, Audience, AuthContext, AuthStrength, Challenge, ClientType, Creation,
    Entropy, ParkedRequest, ParkedSignInStatus, PrincipalId, RandomSource, Recognized,
    RegisteredRedirects, Retrieved, SessionHash, Sessions, Timestamp,
};
use tokio::runtime::Handle;

use super::helpers::{
    CALLERS, REDIRECT, ROUNDS, at, authorization_details, before, cimd_client_identifier,
    deterministic_handle, digest, jwk_thumbprint, mint_handle, parked_request, principal_id,
    require_send,
};
use super::lazy::sessions_lazy_future;

/// Asserts the contract of a [`Sessions`] capability.
///
/// This suite verifies unknown handle refusal, read-only
/// `parked_sign_in_requirements` checks across live (`required_acr: None` and
/// `required_acr: Some(Acr::Level2)`), unknown, expired, and consent-step
/// handles, duplicate handle refusal and explicit `now` expiry sweep on
/// `park`, atomic sign-in admission (`AwaitingSignIn` to `AwaitingConsent`),
/// atomic [`Retrieved::InsufficientAcr`] refusal without session creation,
/// `authorization_details` and empty-`Scope` persistence, refusal without
/// mutation for `AwaitingConsent` handles and colliding session digests,
/// read-only `lookup` without expiry extension, exclusive deadlines,
/// monotonic-forward `touch`, `AuthStrength` and `ParkedRequest::dpop_jkt`
/// persistence, atomic `destroy` returning [`Recognized`], atomic
/// `destroy_by_principal` with principal isolation and idempotency,
/// multi-threaded contention races across `admit`, `InsufficientAcr`,
/// `consume`, `touch`, `destroy`, and `destroy_by_principal`, and lazy-future
/// deferral.
///
/// # Security Invariant
///
/// This suite prints no minted handle and no session digest. It reads no wall
/// clock and supplies every instant explicitly from `now`.
///
/// # Panics
///
/// Panics when the store violates any transition invariant, reports a fault
/// where the contract specifies an outcome, or when `source` cannot mint a
/// handle.
pub async fn sessions(store: &dyn Sessions, source: &dyn RandomSource, now: Timestamp) {
    let entropy = Entropy::new(source);
    sessions_unknown_handles(store, entropy, now).await;
    sessions_parked_sign_in_requirements(store, entropy, now).await;
    sessions_park_and_admit(store, entropy, now).await;
    sessions_step_up_and_authorization_details(store, entropy, now).await;
    sessions_park_expiry_sweep(store, entropy, now).await;
    sessions_admit_rejects_invalid_transitions(store, entropy, now).await;
    sessions_lookup_and_touch(store, entropy, now).await;
    sessions_auth_strength_and_dpop(store, now).await;
    sessions_destroy(store, entropy, now).await;
    sessions_destroy_by_principal(store, entropy, now).await;
    sessions_concurrent_admit(store, entropy, now).await;
    sessions_concurrent_consume(store, entropy, now).await;
    sessions_concurrent_destroy(store, entropy, now).await;
    sessions_cross_method_races(store, entropy, now).await;
    sessions_lazy_future(store, now, 0xe1).await;
}

/// Verifies that unparked handles produce `Unknown` and create no side effects.
async fn sessions_unknown_handles(store: &dyn Sessions, entropy: Entropy<'_>, now: Timestamp) {
    let principal = principal_id();
    let long = at(now, 60_000);
    let guessed = mint_handle(entropy);
    let next = mint_handle(entropy);
    let absent = digest(0x01, 0);

    let refused = require_send(store.admit(AdmissionRequest {
        handle: guessed.clone(),
        session: absent,
        principal,
        auth_strength: AuthStrength::password_only(),
        next_handle: next.clone(),
        now,
        session_expires_at: long,
        parked_expires_at: long,
    }))
    .await
    .expect("an admission answers rather than reporting a fault");
    assert_eq!(
        refused,
        Retrieved::Unknown,
        "an unparked handle must report Unknown on admit"
    );
    assert_eq!(
        require_send(store.consume(guessed, now))
            .await
            .expect("a consent lookup answers rather than reporting a fault"),
        Retrieved::Unknown,
        "an unparked handle must report Unknown on consume"
    );
    assert_eq!(
        require_send(store.lookup(absent, now))
            .await
            .expect("a lookup answers rather than reporting a fault"),
        Recognized::Unknown,
        "a refused admission must create no session visible to lookup"
    );
    assert_eq!(
        require_send(store.touch(absent, now, long))
            .await
            .expect("a touch answers rather than reporting a fault"),
        Recognized::Unknown,
        "a refused admission must create no session"
    );
    assert_eq!(
        require_send(store.consume(next, now))
            .await
            .expect("a consent lookup answers without a fault"),
        Retrieved::Unknown,
        "a refused admission must not park next_handle"
    );
}

/// Verifies read-only `parked_sign_in_requirements` semantics across unknown,
/// live `AwaitingSignIn` (with `required_acr: None` and
/// `required_acr: Some(Acr::Level2)`), expired, and `AwaitingConsent` handles.
async fn sessions_parked_sign_in_requirements(
    store: &dyn Sessions,
    entropy: Entropy<'_>,
    now: Timestamp,
) {
    let principal = principal_id();
    let short = at(now, 1_000);
    let long = at(now, 60_000);
    let request = parked_request();
    let expected_consent = request.awaiting_consent(
        principal.clone(),
        AuthContext::new(now, AuthStrength::password_only()),
    );

    // Unknown handle returns Absent.
    let unknown = mint_handle(entropy);
    assert_eq!(
        require_send(store.parked_sign_in_requirements(unknown, now))
            .await
            .expect("checking an unknown handle answers without a fault"),
        ParkedSignInStatus::Absent,
        "parked_sign_in_requirements must return Absent for an unknown handle"
    );

    // Live AwaitingSignIn handle without required_acr returns Awaiting { required_acr: None },
    // stays readable on repeat calls, and remains admissible afterward.
    let sign_in_handle = mint_handle(entropy);
    assert_eq!(
        require_send(store.park(sign_in_handle.clone(), request.clone(), now, long))
            .await
            .expect("parking a fresh sign-in handle answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.parked_sign_in_requirements(sign_in_handle.clone(), now))
            .await
            .expect("checking a live sign-in handle answers without a fault"),
        ParkedSignInStatus::Awaiting { required_acr: None },
        "parked_sign_in_requirements must return Awaiting {{ required_acr: None }} for a live handle without step-up"
    );
    assert_eq!(
        require_send(store.parked_sign_in_requirements(sign_in_handle.clone(), before(long, 1)))
            .await
            .expect("checking a live sign-in handle a second time answers without a fault"),
        ParkedSignInStatus::Awaiting { required_acr: None },
        "parked_sign_in_requirements must be read-only and keep the handle live on repeated calls"
    );
    assert_eq!(
        require_send(store.parked_consent(sign_in_handle.clone(), now))
            .await
            .expect("checking parked_consent on an AwaitingSignIn handle answers without a fault"),
        None,
        "parked_consent must return None for a handle still at AwaitingSignIn"
    );

    // Live AwaitingSignIn handle with required_acr: Some(Acr::Level2) reports it accurately.
    let step_up_handle = mint_handle(entropy);
    let step_up_req = request.clone().with_required_acr(Some(Acr::Level2));
    assert_eq!(
        require_send(store.park(step_up_handle.clone(), step_up_req.clone(), now, long))
            .await
            .expect("parking a step-up sign-in handle answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.parked_sign_in_requirements(step_up_handle.clone(), now))
            .await
            .expect("checking a live step-up sign-in handle answers without a fault"),
        ParkedSignInStatus::Awaiting {
            required_acr: Some(Acr::Level2),
        },
        "parked_sign_in_requirements must report required_acr: Some(Acr::Level2)"
    );
    assert_eq!(
        require_send(store.consume(step_up_handle, now))
            .await
            .expect("cleanup consume of step-up handle answers without a fault"),
        Retrieved::Found(step_up_req)
    );

    let session = digest(0x13, 0);
    let consent_handle = mint_handle(entropy);
    assert_eq!(
        require_send(store.admit(AdmissionRequest {
            handle: sign_in_handle.clone(),
            session,
            principal: principal.clone(),
            auth_strength: AuthStrength::password_only(),
            next_handle: consent_handle.clone(),
            now,
            session_expires_at: long,
            parked_expires_at: long,
        }))
        .await
        .expect("admitting after parked_sign_in_requirements answers without a fault"),
        Retrieved::Found(expected_consent.clone()),
        "parked_sign_in_requirements must not consume or mutate the parked request before admit"
    );

    // The consumed sign-in handle and the newly parked AwaitingConsent handle
    // both return Absent for parked_sign_in_requirements, while parked_consent
    // returns the live AwaitingConsent handle without consuming it.
    assert_eq!(
        require_send(store.parked_sign_in_requirements(sign_in_handle.clone(), now))
            .await
            .expect("checking a consumed sign-in handle answers without a fault"),
        ParkedSignInStatus::Absent,
        "parked_sign_in_requirements must return Absent after admit consumes the sign-in handle"
    );
    assert_eq!(
        require_send(store.parked_consent(sign_in_handle, now))
            .await
            .expect("checking parked_consent on a consumed sign-in handle answers without a fault"),
        None,
        "parked_consent must return None for a consumed sign-in handle"
    );
    assert_eq!(
        require_send(store.parked_sign_in_requirements(consent_handle.clone(), now))
            .await
            .expect("checking an AwaitingConsent handle answers without a fault"),
        ParkedSignInStatus::Absent,
        "parked_sign_in_requirements must return Absent for a handle advanced to AwaitingConsent"
    );
    assert_eq!(
        require_send(store.parked_consent(consent_handle.clone(), now))
            .await
            .expect(
                "checking parked_consent on a live AwaitingConsent handle answers without a fault"
            ),
        Some(expected_consent.clone()),
        "parked_consent must return the live AwaitingConsent parked request"
    );
    assert_eq!(
        require_send(store.parked_consent(consent_handle.clone(), before(long, 1)))
            .await
            .expect("checking parked_consent a second time answers without a fault"),
        Some(expected_consent.clone()),
        "parked_consent must be read-only and idempotent while live"
    );
    assert_eq!(
        require_send(store.parked_consent(consent_handle.clone(), long))
            .await
            .expect("checking parked_consent at exact expiry answers without a fault"),
        None,
        "parked_consent must return None at exact expiry"
    );
    assert_eq!(
        require_send(store.consume(consent_handle.clone(), now))
            .await
            .expect("consuming the consent handle answers without a fault"),
        Retrieved::Found(expected_consent),
        "parked_consent must not mutate or consume an AwaitingConsent handle"
    );
    assert_eq!(
        require_send(store.parked_consent(consent_handle, now))
            .await
            .expect("checking parked_consent after consume answers without a fault"),
        None,
        "parked_consent must return None after consume"
    );

    // Directly parked AwaitingConsent handle returns Absent.
    let direct_consent = mint_handle(entropy);
    let direct_request = request.awaiting_consent(
        principal,
        AuthContext::new(now, AuthStrength::password_only()),
    );
    assert_eq!(
        require_send(store.park(direct_consent.clone(), direct_request.clone(), now, long))
            .await
            .expect("parking an AwaitingConsent handle answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.parked_sign_in_requirements(direct_consent.clone(), now))
            .await
            .expect("checking a directly parked AwaitingConsent handle answers without a fault"),
        ParkedSignInStatus::Absent,
        "parked_sign_in_requirements must return Absent for a directly parked AwaitingConsent handle"
    );
    assert_eq!(
        require_send(store.consume(direct_consent, now))
            .await
            .expect("cleanup consume answers without a fault"),
        Retrieved::Found(direct_request)
    );

    // Expired handles (now == expires_at and now > expires_at) return Absent.
    let expiring = mint_handle(entropy);
    assert_eq!(
        require_send(store.park(expiring.clone(), request.clone(), now, short))
            .await
            .expect("parking an expiring sign-in handle answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.parked_sign_in_requirements(expiring.clone(), before(short, 1)))
            .await
            .expect("checking one millisecond before expiry answers without a fault"),
        ParkedSignInStatus::Awaiting { required_acr: None },
        "parked_sign_in_requirements must return Awaiting strictly before expires_at"
    );
    assert_eq!(
        require_send(store.parked_sign_in_requirements(expiring.clone(), short))
            .await
            .expect("checking at expires_at answers without a fault"),
        ParkedSignInStatus::Absent,
        "parked_sign_in_requirements must return Absent when now equals expires_at"
    );
    assert_eq!(
        require_send(store.parked_sign_in_requirements(expiring, at(short, 1)))
            .await
            .expect("checking after expires_at answers without a fault"),
        ParkedSignInStatus::Absent,
        "parked_sign_in_requirements must return Absent when now exceeds expires_at"
    );

    let at_now = mint_handle(entropy);
    assert_eq!(
        require_send(store.park(at_now.clone(), request, now, now))
            .await
            .expect("parking with deadline equal to now answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.parked_sign_in_requirements(at_now, now))
            .await
            .expect("checking a handle expiring at now answers without a fault"),
        ParkedSignInStatus::Absent,
        "parked_sign_in_requirements must return Absent for a handle whose deadline equals now"
    );

    assert!(
        matches!(
            require_send(store.destroy(session, now))
                .await
                .expect("cleanup destroy answers without a fault"),
            Recognized::Live(_)
        ),
        "cleanup destroy must recognize the live session"
    );
}

/// Verifies `park` uniqueness, atomic `admit` state advancement, and single-use
/// `consume`.
async fn sessions_park_and_admit(store: &dyn Sessions, entropy: Entropy<'_>, now: Timestamp) {
    let principal = principal_id();
    let long = at(now, 60_000);
    let request = parked_request();
    let expected_consent = request.awaiting_consent(
        principal.clone(),
        AuthContext::new(now, AuthStrength::password_only()),
    );

    let handle = mint_handle(entropy);
    let created = require_send(store.park(handle.clone(), request.clone(), now, long))
        .await
        .expect("parking a fresh handle answers without a fault");
    assert_eq!(created, Creation::Created, "a fresh handle parks once");

    let duplicate = require_send(store.park(handle.clone(), expected_consent.clone(), now, long))
        .await
        .expect("parking a duplicate handle answers with Creation::Duplicate");
    assert_eq!(
        duplicate,
        Creation::Duplicate,
        "a live handle must report Creation::Duplicate without replacing the stored request"
    );

    let session = digest(0x02, 0);
    let consent_handle = mint_handle(entropy);
    let admitted = require_send(store.admit(AdmissionRequest {
        handle: handle.clone(),
        session,
        principal: principal.clone(),
        auth_strength: AuthStrength::password_only(),
        next_handle: consent_handle.clone(),
        now,
        session_expires_at: long,
        parked_expires_at: long,
    }))
    .await
    .expect("admitting a live sign-in handle answers without a fault");
    assert_eq!(
        admitted,
        Retrieved::Found(expected_consent.clone()),
        "admit must advance AwaitingSignIn to AwaitingConsent with the authenticated principal"
    );

    let second_next = mint_handle(entropy);
    let twice = require_send(store.admit(AdmissionRequest {
        handle,
        session: digest(0x03, 0),
        principal,
        auth_strength: AuthStrength::password_only(),
        next_handle: second_next.clone(),
        now,
        session_expires_at: long,
        parked_expires_at: long,
    }))
    .await
    .expect("a consumed handle answers without a fault");
    assert_eq!(
        twice,
        Retrieved::Unknown,
        "admit must consume the original handle"
    );
    assert_eq!(
        require_send(store.touch(digest(0x03, 0), now, long))
            .await
            .expect("a touch answers without a fault"),
        Recognized::Unknown,
        "a second admit must create no session"
    );
    assert_eq!(
        require_send(store.consume(second_next, now))
            .await
            .expect("a consume answers without a fault"),
        Retrieved::Unknown,
        "a second admit must park no consent handle"
    );

    let consumed = require_send(store.consume(consent_handle.clone(), now))
        .await
        .expect("consuming the parked consent handle answers without a fault");
    assert_eq!(
        consumed,
        Retrieved::Found(expected_consent),
        "admit must park the advanced AwaitingConsent request under next_handle"
    );
    assert_eq!(
        require_send(store.consume(consent_handle, now))
            .await
            .expect("consuming a spent consent handle answers without a fault"),
        Retrieved::Unknown,
        "consume must spend the consent handle so one request produces one grant"
    );
    assert!(
        matches!(
            require_send(store.touch(session, now, long))
                .await
                .expect("touching the admitted session answers without a fault"),
            Recognized::Live(_)
        ),
        "consuming a consent handle must not destroy the authenticated session"
    );
    assert!(matches!(
        require_send(store.destroy(session, now))
            .await
            .expect("cleanup destroy succeeds"),
        Recognized::Live(_)
    ));
}

/// Verifies RFC 9470 atomic [`Retrieved::InsufficientAcr`] enforcement,
/// concurrent barrier safety on insufficient assurance, and RFC 9396
/// `authorization_details` plus empty-`Scope` and
/// [`carozo::ClientIdentifier::MetadataUrl`] round-trips.
async fn sessions_step_up_and_authorization_details(
    store: &dyn Sessions,
    entropy: Entropy<'_>,
    now: Timestamp,
) {
    let runtime = Handle::current();
    let principal = principal_id();
    let long = at(now, 60_000);
    let details = authorization_details();
    let redirect = RegisteredRedirects::new(ClientType::Web, &[REDIRECT])
        .expect("valid redirect")
        .matches(REDIRECT)
        .expect("exact match");
    let cimd_client = cimd_client_identifier("sessions-step-up");
    let step_up_rar_request = ParkedRequest::new(
        cimd_client.clone(),
        carozo::GrantedPermissions::from_authorization_details(details.clone()),
        Challenge::parse(&"a".repeat(43)).expect("valid challenge"),
        redirect,
        None,
    )
    .with_required_acr(Some(Acr::Level2));

    // 1. Atomic InsufficientAcr: handle is consumed, zero session is created,
    //    and next_handle is not parked.
    for (idx, weak_strength) in [
        AuthStrength::password_only(),
        AuthStrength::passkey_presence_only(),
    ]
    .into_iter()
    .enumerate()
    {
        let handle = mint_handle(entropy);
        let next_handle = mint_handle(entropy);
        let session = digest(0x95, idx as u32);
        assert_eq!(
            require_send(store.park(handle.clone(), step_up_rar_request.clone(), now, long))
                .await
                .expect("parking step-up request succeeds"),
            Creation::Created
        );
        assert_eq!(
            require_send(store.parked_sign_in_requirements(handle.clone(), now))
                .await
                .expect("checking step-up requirements succeeds"),
            ParkedSignInStatus::Awaiting {
                required_acr: Some(Acr::Level2),
            }
        );

        let refused = require_send(store.admit(AdmissionRequest {
            handle: handle.clone(),
            session,
            principal: principal.clone(),
            auth_strength: weak_strength,
            next_handle: next_handle.clone(),
            now,
            session_expires_at: long,
            parked_expires_at: long,
        }))
        .await
        .expect("admitting with insufficient ACR answers without a fault");
        assert_eq!(
            refused,
            Retrieved::InsufficientAcr {
                request: Box::new(step_up_rar_request.clone()),
                required_acr: Acr::Level2,
            },
            "admit must atomically return InsufficientAcr carrying the consumed parked request and required_acr"
        );
        assert_eq!(
            require_send(store.parked_sign_in_requirements(handle.clone(), now))
                .await
                .expect("requirements after InsufficientAcr answers without a fault"),
            ParkedSignInStatus::Absent,
            "InsufficientAcr must atomically consume the parked handle"
        );
        assert_eq!(
            require_send(store.consume(handle.clone(), now))
                .await
                .expect("consume after InsufficientAcr answers without a fault"),
            Retrieved::Unknown,
            "InsufficientAcr must leave the original handle unconsumable"
        );
        assert_eq!(
            require_send(store.admit(AdmissionRequest {
                handle,
                session: digest(0x95, 100 + idx as u32),
                principal: principal.clone(),
                auth_strength: AuthStrength::password_and_totp(),
                next_handle: mint_handle(entropy),
                now,
                session_expires_at: long,
                parked_expires_at: long,
            }))
            .await
            .expect("second admit after InsufficientAcr answers without a fault"),
            Retrieved::Unknown,
            "a handle consumed by InsufficientAcr must not admit a subsequent retry"
        );
        assert_eq!(
            require_send(store.lookup(session, now))
                .await
                .expect("lookup after InsufficientAcr answers without a fault"),
            Recognized::Unknown,
            "InsufficientAcr must create no session visible to lookup"
        );
        assert_eq!(
            require_send(store.touch(session, now, long))
                .await
                .expect("touch after InsufficientAcr answers without a fault"),
            Recognized::Unknown,
            "InsufficientAcr must create no session visible to touch"
        );
        assert_eq!(
            require_send(store.consume(next_handle, now))
                .await
                .expect("consume next_handle after InsufficientAcr answers without a fault"),
            Retrieved::Unknown,
            "InsufficientAcr must not park next_handle"
        );
    }

    // 2. Sufficient ACR (Level2) admits and preserves authorization_details,
    //    empty Scope, required_acr, and MetadataUrl client through admit -> consume.
    let ok_handle = mint_handle(entropy);
    let ok_next = mint_handle(entropy);
    let ok_session = digest(0x96, 0);
    let expected_advanced = step_up_rar_request.awaiting_consent(
        principal.clone(),
        AuthContext::new(now, AuthStrength::passkey_user_verified()),
    );
    assert_eq!(
        require_send(store.park(ok_handle.clone(), step_up_rar_request.clone(), now, long))
            .await
            .expect("parking step-up RAR request succeeds"),
        Creation::Created
    );
    match require_send(store.admit(AdmissionRequest {
        handle: ok_handle,
        session: ok_session,
        principal: principal.clone(),
        auth_strength: AuthStrength::passkey_user_verified(),
        next_handle: ok_next.clone(),
        now,
        session_expires_at: long,
        parked_expires_at: long,
    }))
    .await
    .expect("admitting with Level2 assurance succeeds")
    {
        Retrieved::Found(admitted) => {
            assert_eq!(admitted, expected_advanced);
            assert_eq!(admitted.client(), &cimd_client);
            assert!(admitted.scopes().is_empty());
            assert_eq!(admitted.authorization_details(), Some(&details));
            assert_eq!(admitted.required_acr(), Some(Acr::Level2));
        }
        other => panic!("expected Retrieved::Found for Level2 step-up admit, got {other:?}"),
    }
    match require_send(store.consume(ok_next, now))
        .await
        .expect("consuming step-up RAR consent handle succeeds")
    {
        Retrieved::Found(consumed) => {
            assert_eq!(consumed, expected_advanced);
            assert_eq!(consumed.client(), &cimd_client);
            assert!(consumed.scopes().is_empty());
            assert_eq!(consumed.authorization_details(), Some(&details));
            assert_eq!(consumed.required_acr(), Some(Acr::Level2));
        }
        other => panic!("expected Retrieved::Found on consume, got {other:?}"),
    }
    assert!(matches!(
        require_send(store.destroy(ok_session, now))
            .await
            .expect("cleanup destroy succeeds"),
        Recognized::Live(_)
    ));

    // 3. Concurrent barrier safety for InsufficientAcr: all callers present
    //    Level1 against a Level2 handle -> exactly 1 InsufficientAcr,
    //    CALLERS - 1 Unknown, 0 sessions, 0 next_handles.
    for round in 0..ROUNDS {
        let handle = mint_handle(entropy);
        assert_eq!(
            require_send(store.park(handle.clone(), step_up_rar_request.clone(), now, long))
                .await
                .expect("parking concurrent InsufficientAcr handle succeeds"),
            Creation::Created
        );
        let digests: Vec<SessionHash> = (0..CALLERS)
            .map(|caller| digest(0x97, round * CALLERS as u32 + caller as u32))
            .collect();
        let mut next_handles = Vec::with_capacity(CALLERS);
        for _ in 0..CALLERS {
            next_handles.push(mint_handle(entropy));
        }
        let barrier = Barrier::new(CALLERS);
        let mut insufficient = 0_u32;
        let mut unknown = 0_u32;

        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for (session, next_handle) in digests.iter().zip(next_handles.iter()) {
                let runtime = &runtime;
                let barrier = &barrier;
                let handle = &handle;
                let principal = principal.clone();
                let next_handle = next_handle.clone();
                let session = *session;
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.admit(AdmissionRequest {
                            handle: handle.clone(),
                            session,
                            principal,
                            auth_strength: AuthStrength::password_only(),
                            next_handle,
                            now,
                            session_expires_at: long,
                            parked_expires_at: long,
                        })))
                        .expect("concurrent InsufficientAcr admit answers without a fault")
                }));
            }
            for thread in threads {
                match thread.join().expect("InsufficientAcr caller completes") {
                    Retrieved::InsufficientAcr {
                        request: parked,
                        required_acr,
                    } => {
                        assert_eq!(
                            parked.as_ref(),
                            &step_up_rar_request,
                            "round {round}: InsufficientAcr must return the exact parked request"
                        );
                        assert_eq!(
                            required_acr,
                            Acr::Level2,
                            "round {round}: InsufficientAcr must carry the exact required_acr"
                        );
                        insufficient += 1;
                    }
                    Retrieved::Unknown => unknown += 1,
                    other => panic!(
                        "round {round}: concurrent Level1 admit on Level2 handle returned unexpected {other:?}"
                    ),
                }
            }
        });
        assert_eq!(
            (insufficient, unknown),
            (1, CALLERS as u32 - 1),
            "round {round}: exactly one caller must receive InsufficientAcr and every other caller must receive Unknown"
        );
        for session in &digests {
            assert_eq!(
                require_send(store.lookup(*session, now))
                    .await
                    .expect("post-race lookup answers without a fault"),
                Recognized::Unknown,
                "round {round}: concurrent InsufficientAcr must create zero sessions"
            );
        }
        for next_handle in next_handles {
            assert_eq!(
                require_send(store.consume(next_handle, now))
                    .await
                    .expect("post-race consume answers without a fault"),
                Retrieved::Unknown,
                "round {round}: concurrent InsufficientAcr must park zero consent handles"
            );
        }
    }

    // 4. Mixed-strength concurrent barrier race: half Level1, half Level2 on
    //    one Level2 handle -> exactly 1 winner (Found XOR InsufficientAcr),
    //    with sessions and next_handles existing if and only if Found won.
    for round in 0..ROUNDS {
        let handle = mint_handle(entropy);
        assert_eq!(
            require_send(store.park(handle.clone(), step_up_rar_request.clone(), now, long))
                .await
                .expect("parking mixed-strength race handle succeeds"),
            Creation::Created
        );
        let digests: Vec<SessionHash> = (0..CALLERS)
            .map(|caller| digest(0x98, round * CALLERS as u32 + caller as u32))
            .collect();
        let mut next_handles = Vec::with_capacity(CALLERS);
        for _ in 0..CALLERS {
            next_handles.push(mint_handle(entropy));
        }
        let barrier = Barrier::new(CALLERS);
        let mut found = 0_u32;
        let mut insufficient = 0_u32;
        let mut unknown = 0_u32;

        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for (slot, (session, next_handle)) in
                digests.iter().zip(next_handles.iter()).enumerate()
            {
                let runtime = &runtime;
                let barrier = &barrier;
                let handle = &handle;
                let principal = principal.clone();
                let next_handle = next_handle.clone();
                let session = *session;
                let strength = if slot % 2 == 0 {
                    AuthStrength::password_only()
                } else {
                    AuthStrength::password_and_totp()
                };
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.admit(AdmissionRequest {
                            handle: handle.clone(),
                            session,
                            principal,
                            auth_strength: strength,
                            next_handle,
                            now,
                            session_expires_at: long,
                            parked_expires_at: long,
                        })))
                        .expect("concurrent mixed-strength admit answers without a fault")
                }));
            }
            for thread in threads {
                match thread.join().expect("mixed-strength caller completes") {
                    Retrieved::Found(_) => found += 1,
                    Retrieved::InsufficientAcr { required_acr, .. } => {
                        assert_eq!(required_acr, Acr::Level2);
                        insufficient += 1;
                    }
                    Retrieved::Unknown => unknown += 1,
                    other => panic!("round {round}: unexpected admit outcome {other:?}"),
                }
            }
        });
        assert_eq!(
            found + insufficient,
            1,
            "round {round}: exactly one caller must claim the handle via Found or InsufficientAcr"
        );
        assert_eq!(
            unknown,
            CALLERS as u32 - 1,
            "round {round}: every other caller must observe Unknown"
        );
        let mut live_sessions = 0_u32;
        for session in &digests {
            if matches!(
                require_send(store.destroy(*session, now))
                    .await
                    .expect("cleanup destroy answers without a fault"),
                Recognized::Live(_)
            ) {
                live_sessions += 1;
            }
        }
        let mut live_next = 0_u32;
        for next_handle in next_handles {
            if matches!(
                require_send(store.consume(next_handle, now))
                    .await
                    .expect("cleanup consume answers without a fault"),
                Retrieved::Found(_)
            ) {
                live_next += 1;
            }
        }
        assert_eq!(
            (live_sessions, live_next),
            (found, found),
            "round {round}: session and consent handle must exist if and only if Found won"
        );
    }
}

/// Verifies that [`Sessions::park`] sweeps an expired entry purely from the
/// explicit `now` passed to `park` without any intervening read or consume call.
async fn sessions_park_expiry_sweep(store: &dyn Sessions, entropy: Entropy<'_>, now: Timestamp) {
    let short = at(now, 1_000);
    let long = at(now, 60_000);
    let handle = mint_handle(entropy);
    let first = parked_request();
    let replacement = parked_request().awaiting_consent(
        principal_id(),
        AuthContext::new(now, AuthStrength::password_only()),
    );

    assert_eq!(
        require_send(store.park(handle.clone(), first, now, short))
            .await
            .expect("initial park answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.park(handle.clone(), replacement.clone(), before(short, 1), long))
            .await
            .expect("duplicate park before expiry answers without a fault"),
        Creation::Duplicate,
        "park must refuse replacing an entry strictly before its expiry"
    );
    // Call park again at `now == short` with no intervening read/consume call:
    // the store must evict the expired entry purely from the explicit `now`.
    assert_eq!(
        require_send(store.park(handle.clone(), replacement.clone(), short, long))
            .await
            .expect("park at expiry boundary answers without a fault"),
        Creation::Created,
        "park must sweep an expired entry using the explicit now parameter"
    );
    assert_eq!(
        require_send(store.consume(handle, short))
            .await
            .expect("consume answers without a fault"),
        Retrieved::Found(replacement),
        "consume must return the replacement request parked after expiry sweep"
    );
}

/// Verifies that `admit` refuses an already-`AwaitingConsent` handle and a
/// colliding `SessionHash` without mutating stored state.
async fn sessions_admit_rejects_invalid_transitions(
    store: &dyn Sessions,
    entropy: Entropy<'_>,
    now: Timestamp,
) {
    let principal = principal_id();
    let long = at(now, 60_000);
    let consent_request = parked_request().awaiting_consent(
        principal.clone(),
        AuthContext::new(now, AuthStrength::password_only()),
    );
    let consent_handle = mint_handle(entropy);
    assert_eq!(
        require_send(store.park(consent_handle.clone(), consent_request.clone(), now, long))
            .await
            .expect("parking an AwaitingConsent request succeeds"),
        Creation::Created
    );

    let unused_session = digest(0x10, 0);
    let unused_next = mint_handle(entropy);
    let refused = require_send(store.admit(AdmissionRequest {
        handle: consent_handle.clone(),
        session: unused_session,
        principal: principal.clone(),
        auth_strength: AuthStrength::password_only(),
        next_handle: unused_next.clone(),
        now,
        session_expires_at: long,
        parked_expires_at: long,
    }))
    .await
    .expect("admitting an AwaitingConsent handle answers rather than faulting");
    assert_eq!(
        refused,
        Retrieved::Unknown,
        "admit must reject a handle that is already at AwaitingConsent"
    );
    assert_eq!(
        require_send(store.touch(unused_session, now, long))
            .await
            .expect("a touch answers without a fault"),
        Recognized::Unknown,
        "rejecting an AwaitingConsent handle must create no session"
    );
    assert_eq!(
        require_send(store.consume(unused_next, now))
            .await
            .expect("a consume answers without a fault"),
        Retrieved::Unknown,
        "rejecting an AwaitingConsent handle must park no next_handle"
    );
    assert_eq!(
        require_send(store.consume(consent_handle, now))
            .await
            .expect("the untouched AwaitingConsent handle answers without a fault"),
        Retrieved::Found(consent_request),
        "rejecting an AwaitingConsent handle on admit must leave that handle intact"
    );

    let existing_session = digest(0x11, 0);
    let first_handle = mint_handle(entropy);
    let first_next = mint_handle(entropy);
    assert_eq!(
        require_send(store.park(first_handle.clone(), parked_request(), now, long))
            .await
            .expect("parking succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(store.admit(AdmissionRequest {
            handle: first_handle,
            session: existing_session,
            principal: principal.clone(),
            auth_strength: AuthStrength::password_only(),
            next_handle: first_next,
            now,
            session_expires_at: long,
            parked_expires_at: long,
        }))
        .await
        .expect("initial admission succeeds"),
        Retrieved::Found(_)
    ));

    let colliding_handle = mint_handle(entropy);
    let colliding_next = mint_handle(entropy);
    assert_eq!(
        require_send(store.park(colliding_handle.clone(), parked_request(), now, long))
            .await
            .expect("parking succeeds"),
        Creation::Created
    );
    let collision = require_send(store.admit(AdmissionRequest {
        handle: colliding_handle.clone(),
        session: existing_session,
        principal: principal.clone(),
        auth_strength: AuthStrength::password_only(),
        next_handle: colliding_next.clone(),
        now,
        session_expires_at: long,
        parked_expires_at: long,
    }))
    .await;
    assert!(
        collision.is_err(),
        "admit with a duplicate SessionHash must report Unavailable"
    );
    assert_eq!(
        require_send(store.consume(colliding_next, now))
            .await
            .expect("consume answers without a fault"),
        Retrieved::Unknown,
        "a colliding SessionHash must not park next_handle"
    );
    assert!(
        matches!(
            require_send(store.touch(existing_session, now, long))
                .await
                .expect("touch answers without a fault"),
            Recognized::Live(_)
        ),
        "a colliding SessionHash must preserve the existing session"
    );
    let retry_next = mint_handle(entropy);
    let retry_session = digest(0x12, 0);
    assert!(
        matches!(
            require_send(store.admit(AdmissionRequest {
                handle: colliding_handle,
                session: retry_session,
                principal,
                auth_strength: AuthStrength::password_only(),
                next_handle: retry_next,
                now,
                session_expires_at: long,
                parked_expires_at: long,
            }))
            .await
            .expect("retrying with a fresh SessionHash succeeds"),
            Retrieved::Found(_)
        ),
        "a colliding SessionHash must not consume the original parked handle"
    );
    let _ = require_send(store.destroy(existing_session, now)).await;
    let _ = require_send(store.destroy(retry_session, now)).await;
}

/// Verifies read-only `lookup`, exclusive parked deadlines, and
/// monotonic-forward session `touch`.
async fn sessions_lookup_and_touch(store: &dyn Sessions, entropy: Entropy<'_>, now: Timestamp) {
    let principal = principal_id();
    let short = at(now, 1_000);
    let long = at(now, 60_000);
    let far = at(now, 3_600_000);
    let request = parked_request();

    let expired = mint_handle(entropy);
    assert_eq!(
        require_send(store.park(expired.clone(), request.clone(), now, now))
            .await
            .expect("parking with deadline at now succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.admit(AdmissionRequest {
            handle: expired.clone(),
            session: digest(0x04, 0),
            principal: principal.clone(),
            auth_strength: AuthStrength::password_only(),
            next_handle: mint_handle(entropy),
            now,
            session_expires_at: long,
            parked_expires_at: long,
        }))
        .await
        .expect("admitting an expired handle answers without a fault"),
        Retrieved::Unknown,
        "a parked request at its deadline is unreachable on admit"
    );
    assert_eq!(
        require_send(store.consume(expired, now))
            .await
            .expect("consuming an expired handle answers without a fault"),
        Retrieved::Unknown,
        "a parked request at its deadline is unreachable on consume"
    );

    let early = mint_handle(entropy);
    assert_eq!(
        require_send(store.park(early.clone(), request.clone(), now, short))
            .await
            .expect("parking with near deadline succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.consume(early, before(short, 1)))
            .await
            .expect("consuming one millisecond before deadline succeeds"),
        Retrieved::Found(request.clone()),
        "a parked request remains readable strictly before its deadline"
    );

    let boundary = mint_handle(entropy);
    assert_eq!(
        require_send(store.park(boundary.clone(), request.clone(), now, short))
            .await
            .expect("parking with near deadline succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.admit(AdmissionRequest {
            handle: boundary,
            session: digest(0x05, 0),
            principal: principal.clone(),
            auth_strength: AuthStrength::password_only(),
            next_handle: mint_handle(entropy),
            now: short,
            session_expires_at: long,
            parked_expires_at: long,
        }))
        .await
        .expect("admitting at deadline answers without a fault"),
        Retrieved::Unknown,
        "a parked deadline is exclusive on admit"
    );

    let boundary = mint_handle(entropy);
    assert_eq!(
        require_send(store.park(boundary.clone(), request, now, short))
            .await
            .expect("parking with near deadline succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.consume(boundary, short))
            .await
            .expect("consuming at deadline answers without a fault"),
        Retrieved::Unknown,
        "a parked deadline is exclusive on consume"
    );

    let held = mint_handle(entropy);
    let session = digest(0x06, 0);
    assert_eq!(
        require_send(store.park(held.clone(), parked_request(), now, long))
            .await
            .expect("parking succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(store.admit(AdmissionRequest {
            handle: held,
            session,
            principal: principal.clone(),
            auth_strength: AuthStrength::password_only(),
            next_handle: mint_handle(entropy),
            now,
            session_expires_at: long,
            parked_expires_at: long,
        }))
        .await
        .expect("admitting succeeds"),
        Retrieved::Found(_)
    ));

    // Read-only lookup returns Live with exact fields and never extends expiry.
    assert_eq!(
        require_send(store.lookup(digest(0x06, 99), now))
            .await
            .expect("lookup for unknown session answers without a fault"),
        Recognized::Unknown,
        "lookup for an unknown session must return Recognized::Unknown"
    );
    match require_send(store.lookup(session, now))
        .await
        .expect("lookup of a live session answers without a fault")
    {
        Recognized::Live(live) => {
            assert_eq!(live.hash(), session, "lookup preserves the session digest");
            assert_eq!(
                live.principal(),
                &principal,
                "lookup preserves the principal"
            );
            assert_eq!(live.issued_at(), now, "lookup preserves the issue instant");
            assert_eq!(
                live.expires_at(),
                long,
                "lookup preserves the stored expiry without extending it"
            );
            assert_eq!(
                live.auth_strength(),
                AuthStrength::password_only(),
                "lookup preserves the stored authentication strength"
            );
        }
        _ => panic!("lookup of a live session must return Recognized::Live"),
    }
    match require_send(store.lookup(session, before(long, 1)))
        .await
        .expect("lookup one millisecond before expiry answers without a fault")
    {
        Recognized::Live(live) => {
            assert_eq!(
                live.expires_at(),
                long,
                "repeated lookup must not extend session expiry"
            );
        }
        _ => panic!("lookup strictly before expiry must return Recognized::Live"),
    }
    assert_eq!(
        require_send(store.lookup(session, long))
            .await
            .expect("lookup at exact expiry answers without a fault"),
        Recognized::Unknown,
        "lookup at exact expiry must return Recognized::Unknown"
    );
    assert_eq!(
        require_send(store.lookup(session, at(long, 1)))
            .await
            .expect("lookup past expiry answers without a fault"),
        Recognized::Unknown,
        "lookup past expiry must return Recognized::Unknown"
    );

    // lookup at `long` must be read-only and must not delete a session that is
    // still live at `now` when evaluated again at `now`.
    match require_send(store.touch(session, now, short))
        .await
        .expect("touch with an earlier deadline answers without a fault")
    {
        Recognized::Live(live) => {
            assert_eq!(live.hash(), session, "touch preserves the session digest");
            assert_eq!(
                live.principal(),
                &principal,
                "touch preserves the principal"
            );
            assert_eq!(live.issued_at(), now, "touch preserves the issue instant");
            assert_eq!(
                live.expires_at(),
                long,
                "touch must be monotonic forward and never shorten an existing expiry"
            );
        }
        _ => panic!("touch of a live session must return Recognized::Live"),
    }

    match require_send(store.touch(session, now, far))
        .await
        .expect("touch with a later deadline answers without a fault")
    {
        Recognized::Live(live) => {
            assert_eq!(
                live.expires_at(),
                far,
                "touch extends the expiry when the supplied deadline is later"
            );
        }
        _ => panic!("touch of a live session must return Recognized::Live"),
    }

    assert_eq!(
        require_send(store.lookup(session, at(long, 1)))
            .await
            .expect("lookup after touch extension answers without a fault"),
        Recognized::Live(
            carozo::Session::new(session, principal, now, far)
                .with_auth_strength(AuthStrength::password_only())
        ),
        "lookup must reflect the extended expiry after touch"
    );

    assert_eq!(
        require_send(store.touch(session, far, at(far, 1_000)))
            .await
            .expect("touch at expiry answers without a fault"),
        Recognized::Unknown,
        "touch at the stored deadline reports Unknown because expiry is exclusive"
    );
    assert_eq!(
        require_send(store.touch(session, at(far, 1), at(far, 2_000)))
            .await
            .expect("touch after expiry answers without a fault"),
        Recognized::Unknown,
        "an expired session cannot be revived by a subsequent touch"
    );
}

/// Verifies [`AuthStrength`] and [`ParkedRequest::dpop_jkt`] persistence across
/// `park`, `admit`, `consume`, `lookup`, `touch`, and `destroy`.
async fn sessions_auth_strength_and_dpop(store: &dyn Sessions, now: Timestamp) {
    let pid = principal_id();
    let jkt = jwk_thumbprint(0x41);
    let req_aud =
        Audience::parse(&["https://api.example.test/orders"]).expect("valid requested audience");

    for (index, (strength, maybe_jkt, maybe_aud)) in [
        (AuthStrength::password_and_totp(), Some(jkt), Some(req_aud)),
        (AuthStrength::passkey_user_verified(), None, None),
        (AuthStrength::passkey_presence_only(), None, None),
    ]
    .into_iter()
    .enumerate()
    {
        let idx = index as u32;
        let sign_in_handle = deterministic_handle(0x93, idx * 2);
        let consent_handle = deterministic_handle(0x93, idx * 2 + 1);
        let session_hash = digest(0x93, idx);
        let session_exp = at(now, 120_000);
        let extended_exp = at(now, 300_000);
        let parked_exp = at(now, 60_000);
        let req = parked_request()
            .with_dpop_jkt(maybe_jkt.clone())
            .with_requested_audience(maybe_aud.clone());

        assert_eq!(
            require_send(store.park(sign_in_handle.clone(), req, now, parked_exp))
                .await
                .expect("parking sign-in request succeeds"),
            Creation::Created
        );

        match require_send(store.admit(AdmissionRequest {
            handle: sign_in_handle,
            session: session_hash,
            principal: pid.clone(),
            auth_strength: strength,
            next_handle: consent_handle.clone(),
            now,
            session_expires_at: session_exp,
            parked_expires_at: parked_exp,
        }))
        .await
        .expect("admitting a request preserves its authentication strength")
        {
            Retrieved::Found(admitted) => {
                assert_eq!(
                    admitted.auth_strength(),
                    Some(strength),
                    "admit must return ParkedRequest carrying the exact AuthStrength"
                );
                assert_eq!(
                    admitted.dpop_jkt(),
                    maybe_jkt.as_ref(),
                    "admit must preserve ParkedRequest::dpop_jkt"
                );
                assert_eq!(
                    admitted.requested_audience(),
                    maybe_aud.as_ref(),
                    "admit must preserve ParkedRequest::requested_audience"
                );
            }
            other => panic!("expected Retrieved::Found on admit, got {other:?}"),
        }

        match require_send(store.consume(consent_handle, now))
            .await
            .expect("consuming parked consent request answers without a fault")
        {
            Retrieved::Found(consumed) => {
                assert_eq!(
                    consumed.auth_strength(),
                    Some(strength),
                    "parked consent request must persist the exact AuthStrength"
                );
                assert_eq!(
                    consumed.dpop_jkt(),
                    maybe_jkt.as_ref(),
                    "consume must preserve ParkedRequest::dpop_jkt"
                );
                assert_eq!(
                    consumed.requested_audience(),
                    maybe_aud.as_ref(),
                    "consume must preserve ParkedRequest::requested_audience"
                );
            }
            other => panic!("expected Retrieved::Found on consume, got {other:?}"),
        }

        match require_send(store.lookup(session_hash, now))
            .await
            .expect("lookup answers without a fault")
        {
            Recognized::Live(session) => {
                assert_eq!(
                    session.auth_strength(),
                    strength,
                    "lookup must preserve the exact AuthStrength"
                );
                assert_eq!(
                    session.expires_at(),
                    session_exp,
                    "lookup must preserve the original session expiry"
                );
            }
            other => panic!("expected Recognized::Live on lookup, got {other:?}"),
        }

        match require_send(store.touch(session_hash, now, extended_exp))
            .await
            .expect("touching session answers without a fault")
        {
            Recognized::Live(session) => {
                assert_eq!(
                    session.auth_strength(),
                    strength,
                    "touch must preserve the exact AuthStrength across expiry extension"
                );
                assert_eq!(
                    session.expires_at(),
                    extended_exp,
                    "touch must extend session expiry monotonically"
                );
            }
            other => panic!("expected Recognized::Live on touch, got {other:?}"),
        }

        match require_send(store.destroy(session_hash, now))
            .await
            .expect("destroying conformance session succeeds")
        {
            Recognized::Live(destroyed) => {
                assert_eq!(destroyed.auth_strength(), strength);
                assert_eq!(destroyed.expires_at(), extended_exp);
            }
            other => panic!("expected Recognized::Live on destroy, got {other:?}"),
        }
    }
}

/// Verifies atomic [`Sessions::destroy`] returning [`Recognized`] across live,
/// already-destroyed, expired, and unknown session digests.
async fn sessions_destroy(store: &dyn Sessions, entropy: Entropy<'_>, now: Timestamp) {
    let principal = principal_id();
    let long = at(now, 60_000);
    let far = at(now, 3_600_000);

    let handle = mint_handle(entropy);
    let target = digest(0x07, 0);
    assert_eq!(
        require_send(store.park(handle.clone(), parked_request(), now, long))
            .await
            .expect("parking succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(store.admit(AdmissionRequest {
            handle,
            session: target,
            principal: principal.clone(),
            auth_strength: AuthStrength::password_and_totp(),
            next_handle: mint_handle(entropy),
            now,
            session_expires_at: long,
            parked_expires_at: long,
        }))
        .await
        .expect("admission succeeds"),
        Retrieved::Found(_)
    ));

    match require_send(store.destroy(target, now))
        .await
        .expect("destroying a live session succeeds")
    {
        Recognized::Live(removed) => {
            assert_eq!(removed.hash(), target, "destroy returns the removed digest");
            assert_eq!(
                removed.principal(),
                &principal,
                "destroy returns the removed session principal"
            );
            assert_eq!(
                removed.issued_at(),
                now,
                "destroy returns the removed issue instant"
            );
            assert_eq!(
                removed.expires_at(),
                long,
                "destroy returns the removed expiry instant"
            );
            assert_eq!(
                removed.auth_strength(),
                AuthStrength::password_and_totp(),
                "destroy returns the removed authentication strength"
            );
        }
        other => panic!("destroying a live session must return Recognized::Live, got {other:?}"),
    }
    assert_eq!(
        require_send(store.lookup(target, now))
            .await
            .expect("looking up a destroyed session answers without a fault"),
        Recognized::Unknown,
        "a destroyed session must report Unknown on lookup"
    );
    assert_eq!(
        require_send(store.touch(target, now, far))
            .await
            .expect("touching a destroyed session answers without a fault"),
        Recognized::Unknown,
        "a destroyed session must report Unknown on touch"
    );
    assert_eq!(
        require_send(store.destroy(target, now))
            .await
            .expect("destroying the same session twice is idempotent"),
        Recognized::Unknown,
        "a second destroy of the same session must return Recognized::Unknown"
    );
    assert_eq!(
        require_send(store.destroy(digest(0x08, 0), now))
            .await
            .expect("destroying an unknown digest succeeds"),
        Recognized::Unknown,
        "destroying an unknown digest must return Recognized::Unknown"
    );

    // Destroying an already-expired session returns Recognized::Unknown.
    let exp_handle = mint_handle(entropy);
    let exp_session = digest(0x09, 0);
    assert_eq!(
        require_send(store.park(exp_handle.clone(), parked_request(), now, long))
            .await
            .expect("parking succeeds"),
        Creation::Created
    );
    assert!(matches!(
        require_send(store.admit(AdmissionRequest {
            handle: exp_handle,
            session: exp_session,
            principal,
            auth_strength: AuthStrength::password_only(),
            next_handle: mint_handle(entropy),
            now,
            session_expires_at: long,
            parked_expires_at: long,
        }))
        .await
        .expect("admission succeeds"),
        Retrieved::Found(_)
    ));
    assert_eq!(
        require_send(store.destroy(exp_session, long))
            .await
            .expect("destroying an expired session answers without a fault"),
        Recognized::Unknown,
        "destroying a session at now == expires_at must return Recognized::Unknown"
    );
    assert_eq!(
        require_send(store.lookup(exp_session, now))
            .await
            .expect("lookup after expired destroy answers without a fault"),
        Recognized::Unknown,
        "destroying an expired session must remove it so it cannot reappear"
    );
}

/// Verifies atomic [`Sessions::destroy_by_principal`] across multiple sessions
/// per principal, principal isolation, idempotency, and concurrent races.
async fn sessions_destroy_by_principal(store: &dyn Sessions, entropy: Entropy<'_>, now: Timestamp) {
    let runtime = Handle::current();
    let long = at(now, 60_000);
    let far = at(now, 3_600_000);
    let target_principal =
        PrincipalId::parse("conformance-destroy-session-target").expect("valid principal id");
    let sibling_principal =
        PrincipalId::parse("conformance-destroy-session-sibling").expect("valid principal id");
    let unknown_principal =
        PrincipalId::parse("conformance-destroy-session-unknown").expect("valid principal id");

    let target_sessions = [digest(0x51, 0), digest(0x51, 1), digest(0x51, 2)];
    for session in target_sessions {
        let handle = mint_handle(entropy);
        assert_eq!(
            require_send(store.park(handle.clone(), parked_request(), now, long))
                .await
                .expect("parking target session handle succeeds"),
            Creation::Created
        );
        assert!(matches!(
            require_send(store.admit(AdmissionRequest {
                handle,
                session,
                principal: target_principal.clone(),
                auth_strength: AuthStrength::password_only(),
                next_handle: mint_handle(entropy),
                now,
                session_expires_at: long,
                parked_expires_at: long,
            }))
            .await
            .expect("admitting target session succeeds"),
            Retrieved::Found(_)
        ));
    }

    let sibling_sessions = [digest(0x52, 0), digest(0x52, 1)];
    for session in sibling_sessions {
        let handle = mint_handle(entropy);
        assert_eq!(
            require_send(store.park(handle.clone(), parked_request(), now, long))
                .await
                .expect("parking sibling session handle succeeds"),
            Creation::Created
        );
        assert!(matches!(
            require_send(store.admit(AdmissionRequest {
                handle,
                session,
                principal: sibling_principal.clone(),
                auth_strength: AuthStrength::password_and_totp(),
                next_handle: mint_handle(entropy),
                now,
                session_expires_at: long,
                parked_expires_at: long,
            }))
            .await
            .expect("admitting sibling session succeeds"),
            Retrieved::Found(_)
        ));
    }

    assert_eq!(
        require_send(store.destroy_by_principal(unknown_principal))
            .await
            .expect("destroying sessions for an unknown principal answers without a fault"),
        0,
        "destroying sessions for an unknown principal must return 0"
    );

    assert_eq!(
        require_send(store.destroy_by_principal(target_principal.clone()))
            .await
            .expect("destroy_by_principal for target principal answers without a fault"),
        3,
        "destroy_by_principal must remove every session owned by target_principal"
    );
    assert_eq!(
        require_send(store.destroy_by_principal(target_principal))
            .await
            .expect("idempotent second destroy_by_principal answers without a fault"),
        0,
        "a second destroy_by_principal call must be idempotent and return 0"
    );

    for session in target_sessions {
        assert_eq!(
            require_send(store.lookup(session, now))
                .await
                .expect("lookup after destroy_by_principal answers without a fault"),
            Recognized::Unknown,
            "every session destroyed by destroy_by_principal must resolve as Unknown"
        );
        assert_eq!(
            require_send(store.touch(session, now, far))
                .await
                .expect("touch after destroy_by_principal answers without a fault"),
            Recognized::Unknown,
            "every session destroyed by destroy_by_principal must refuse touch"
        );
    }

    for session in sibling_sessions {
        assert!(
            matches!(
                require_send(store.lookup(session, now))
                    .await
                    .expect("lookup for sibling principal answers without a fault"),
                Recognized::Live(_)
            ),
            "destroy_by_principal must leave another principal's sessions intact"
        );
    }

    assert_eq!(
        require_send(store.destroy_by_principal(sibling_principal))
            .await
            .expect("cleanup destroy_by_principal for sibling succeeds"),
        2
    );

    // Six-caller concurrent barrier race on destroy_by_principal: total sum
    // across all callers equals the exact number of stored sessions (3).
    let race_principal =
        PrincipalId::parse("conformance-destroy-session-race").expect("valid principal id");
    let race_sessions = [digest(0x53, 0), digest(0x53, 1), digest(0x53, 2)];
    for session in race_sessions {
        let handle = mint_handle(entropy);
        assert_eq!(
            require_send(store.park(handle.clone(), parked_request(), now, long))
                .await
                .expect("parking race session handle succeeds"),
            Creation::Created
        );
        assert!(matches!(
            require_send(store.admit(AdmissionRequest {
                handle,
                session,
                principal: race_principal.clone(),
                auth_strength: AuthStrength::password_only(),
                next_handle: mint_handle(entropy),
                now,
                session_expires_at: long,
                parked_expires_at: long,
            }))
            .await
            .expect("admitting race session succeeds"),
            Retrieved::Found(_)
        ));
    }

    let barrier = Barrier::new(CALLERS);
    let mut total_destroyed = 0_u64;
    std::thread::scope(|scope| {
        let mut threads = Vec::with_capacity(CALLERS);
        for _ in 0..CALLERS {
            let runtime = &runtime;
            let barrier = &barrier;
            let pid = race_principal.clone();
            threads.push(scope.spawn(move || {
                barrier.wait();
                runtime
                    .block_on(require_send(store.destroy_by_principal(pid)))
                    .expect("concurrent destroy_by_principal answers without a fault")
            }));
        }
        for thread in threads {
            total_destroyed += thread
                .join()
                .expect("destroy_by_principal race caller completes");
        }
    });
    assert_eq!(
        total_destroyed, 3,
        "concurrent destroy_by_principal callers must count each destroyed session at most once"
    );
    for session in race_sessions {
        assert_eq!(
            require_send(store.lookup(session, now))
                .await
                .expect("post-race lookup answers without a fault"),
            Recognized::Unknown,
            "every race session must remain absent after concurrent destroy_by_principal"
        );
    }
}

/// Verifies that concurrent `admit` calls on one handle admit exactly one
/// caller, create one session, and park one consent handle.
async fn sessions_concurrent_admit(store: &dyn Sessions, entropy: Entropy<'_>, now: Timestamp) {
    let runtime = Handle::current();
    let principal = principal_id();
    let far = at(now, 3_600_000);

    for round in 0..ROUNDS {
        let handle = mint_handle(entropy);
        assert_eq!(
            require_send(store.park(handle.clone(), parked_request(), now, far))
                .await
                .expect("parking a round handle succeeds"),
            Creation::Created
        );
        let digests: Vec<SessionHash> = (0..CALLERS)
            .map(|caller| digest(0x41, round * CALLERS as u32 + caller as u32))
            .collect();
        let mut next_handles = Vec::with_capacity(CALLERS);
        for _ in 0..CALLERS {
            next_handles.push(mint_handle(entropy));
        }
        let barrier = Barrier::new(CALLERS);
        let mut admitted = 0_u32;

        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for (session, next_handle) in digests.iter().zip(next_handles.iter()) {
                let runtime = &runtime;
                let barrier = &barrier;
                let handle = &handle;
                let principal = principal.clone();
                let next_handle = next_handle.clone();
                let session = *session;
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.admit(AdmissionRequest {
                            handle: handle.clone(),
                            session,
                            principal,
                            auth_strength: AuthStrength::password_only(),
                            next_handle,
                            now,
                            session_expires_at: far,
                            parked_expires_at: far,
                        })))
                        .expect("a concurrent admission answers without a fault")
                }));
            }
            for thread in threads {
                if matches!(
                    thread.join().expect("the caller completes"),
                    Retrieved::Found(_)
                ) {
                    admitted += 1;
                }
            }
        });
        assert_eq!(
            admitted, 1,
            "round {round}: one handle must admit exactly one concurrent caller"
        );

        let mut live_sessions = 0_u32;
        for session in &digests {
            if matches!(
                require_send(store.touch(*session, now, far))
                    .await
                    .expect("touch answers without a fault"),
                Recognized::Live(_)
            ) {
                live_sessions += 1;
            }
        }
        assert_eq!(
            live_sessions, 1,
            "round {round}: concurrent admission must create exactly one live session"
        );

        let mut live_next = 0_u32;
        for next_handle in next_handles {
            if matches!(
                require_send(store.consume(next_handle, now))
                    .await
                    .expect("consume answers without a fault"),
                Retrieved::Found(_)
            ) {
                live_next += 1;
            }
        }
        assert_eq!(
            live_next, 1,
            "round {round}: concurrent admission must park exactly one consent handle"
        );
    }
}

/// Verifies that concurrent `consume` calls on one consent handle succeed
/// exactly once.
async fn sessions_concurrent_consume(store: &dyn Sessions, entropy: Entropy<'_>, now: Timestamp) {
    let runtime = Handle::current();
    let far = at(now, 3_600_000);
    let consent = parked_request().awaiting_consent(
        principal_id(),
        AuthContext::new(now, AuthStrength::password_only()),
    );

    for round in 0..ROUNDS {
        let handle = mint_handle(entropy);
        assert_eq!(
            require_send(store.park(handle.clone(), consent.clone(), now, far))
                .await
                .expect("parking a round consent handle succeeds"),
            Creation::Created
        );
        let barrier = Barrier::new(CALLERS);
        let mut found = 0_u32;
        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for _ in 0..CALLERS {
                let runtime = &runtime;
                let barrier = &barrier;
                let handle = &handle;
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.consume(handle.clone(), now)))
                        .expect("a concurrent consume answers without a fault")
                }));
            }
            for thread in threads {
                if matches!(
                    thread.join().expect("the caller completes"),
                    Retrieved::Found(_)
                ) {
                    found += 1;
                }
            }
        });
        assert_eq!(
            found, 1,
            "round {round}: one parked consent handle must succeed for exactly one caller"
        );
    }
}

/// Verifies that concurrent `destroy` calls on one live session return
/// [`Recognized::Live`] to at most one caller and [`Recognized::Unknown`] to
/// every other caller.
async fn sessions_concurrent_destroy(store: &dyn Sessions, entropy: Entropy<'_>, now: Timestamp) {
    let runtime = Handle::current();
    let principal = principal_id();
    let far = at(now, 3_600_000);

    for round in 0..ROUNDS {
        let handle = mint_handle(entropy);
        let session = digest(0x44, round);
        assert_eq!(
            require_send(store.park(handle.clone(), parked_request(), now, far))
                .await
                .expect("parking a destroy-race handle succeeds"),
            Creation::Created
        );
        assert!(matches!(
            require_send(store.admit(AdmissionRequest {
                handle,
                session,
                principal: principal.clone(),
                auth_strength: AuthStrength::password_only(),
                next_handle: mint_handle(entropy),
                now,
                session_expires_at: far,
                parked_expires_at: far,
            }))
            .await
            .expect("admitting a destroy-race session succeeds"),
            Retrieved::Found(_)
        ));

        let barrier = Barrier::new(CALLERS);
        let mut live = 0_u32;
        let mut unknown = 0_u32;
        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for _ in 0..CALLERS {
                let runtime = &runtime;
                let barrier = &barrier;
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.destroy(session, now)))
                        .expect("a concurrent destroy answers without a fault")
                }));
            }
            for thread in threads {
                match thread.join().expect("destroy caller completes") {
                    Recognized::Live(removed) => {
                        assert_eq!(removed.hash(), session);
                        live += 1;
                    }
                    Recognized::Unknown => unknown += 1,
                    other => panic!("round {round}: unexpected destroy outcome {other:?}"),
                }
            }
        });
        assert_eq!(
            (live, unknown),
            (1, CALLERS as u32 - 1),
            "round {round}: exactly one concurrent destroy caller must observe Recognized::Live"
        );
        assert_eq!(
            require_send(store.lookup(session, now))
                .await
                .expect("post-race lookup answers without a fault"),
            Recognized::Unknown,
            "round {round}: destroyed session must remain absent after concurrent destroy"
        );
    }
}

/// Verifies cross-method atomicity between `admit` and `consume`, and between
/// `touch` and `destroy`.
async fn sessions_cross_method_races(store: &dyn Sessions, entropy: Entropy<'_>, now: Timestamp) {
    let runtime = Handle::current();
    let principal = principal_id();
    let far = at(now, 3_600_000);

    for round in 0..ROUNDS {
        let handle = mint_handle(entropy);
        let next_handle = mint_handle(entropy);
        let session = digest(0x42, round);
        assert_eq!(
            require_send(store.park(handle.clone(), parked_request(), now, far))
                .await
                .expect("parking a race handle succeeds"),
            Creation::Created
        );
        let barrier = Barrier::new(2);
        let (admit_result, consume_result) = std::thread::scope(|scope| {
            let left = {
                let runtime = &runtime;
                let barrier = &barrier;
                let handle = handle.clone();
                let principal = principal.clone();
                let next_handle = next_handle.clone();
                scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.admit(AdmissionRequest {
                            handle,
                            session,
                            principal,
                            auth_strength: AuthStrength::password_only(),
                            next_handle,
                            now,
                            session_expires_at: far,
                            parked_expires_at: far,
                        })))
                        .expect("concurrent admit answers without a fault")
                })
            };
            let right = {
                let runtime = &runtime;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.consume(handle, now)))
                        .expect("concurrent consume answers without a fault")
                })
            };
            (
                left.join().expect("admit caller completes"),
                right.join().expect("consume caller completes"),
            )
        });

        let admit_won = matches!(admit_result, Retrieved::Found(_));
        let consume_won = matches!(consume_result, Retrieved::Found(_));
        assert_ne!(
            admit_won, consume_won,
            "round {round}: exactly one of admit and consume must claim the handle"
        );

        let session_live = matches!(
            require_send(store.touch(session, now, far))
                .await
                .expect("touch answers without a fault"),
            Recognized::Live(_)
        );
        let next_live = matches!(
            require_send(store.consume(next_handle, now))
                .await
                .expect("consume answers without a fault"),
            Retrieved::Found(_)
        );
        assert_eq!(
            (session_live, next_live),
            (admit_won, admit_won),
            "round {round}: session and next_handle exist if and only if admit won"
        );
    }

    for round in 0..ROUNDS {
        let handle = mint_handle(entropy);
        let session = digest(0x43, round);
        assert_eq!(
            require_send(store.park(handle.clone(), parked_request(), now, far))
                .await
                .expect("parking succeeds"),
            Creation::Created
        );
        assert!(matches!(
            require_send(store.admit(AdmissionRequest {
                handle,
                session,
                principal: principal.clone(),
                auth_strength: AuthStrength::password_only(),
                next_handle: mint_handle(entropy),
                now,
                session_expires_at: at(now, 60_000),
                parked_expires_at: far,
            }))
            .await
            .expect("admission succeeds"),
            Retrieved::Found(_)
        ));

        let barrier = Barrier::new(2);
        let destroyed = std::thread::scope(|scope| {
            let touch_thread = {
                let runtime = &runtime;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.touch(session, now, far)))
                        .expect("concurrent touch answers without a fault")
                })
            };
            let destroy_thread = {
                let runtime = &runtime;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.destroy(session, now)))
                        .expect("concurrent destroy answers without a fault")
                })
            };
            let _ = touch_thread.join().expect("touch caller completes");
            destroy_thread.join().expect("destroy caller completes")
        });

        assert!(
            matches!(destroyed, Recognized::Live(_)),
            "round {round}: destroy racing touch must observe Recognized::Live"
        );
        assert_eq!(
            require_send(store.touch(session, now, far))
                .await
                .expect("post-race touch answers without a fault"),
            Recognized::Unknown,
            "round {round}: a racing touch must never resurrect a destroyed session"
        );
    }
}
