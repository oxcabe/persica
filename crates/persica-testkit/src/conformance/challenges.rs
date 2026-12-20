//! Conformance suite for [`ChallengeStore`].

use std::sync::Barrier;

use carozo::{
    ChallengeStore, Creation, PendingChallenge, Timestamp, TotpHash, TotpSecret, WebAuthnChallenge,
};
use tokio::runtime::Handle;

use super::helpers::{
    CALLERS, at, before, challenge_id, deterministic_handle, principal_id, require_send,
};
use super::lazy::challenge_store_lazy_future;

/// Asserts the contract of a [`ChallengeStore`] capability.
///
/// This suite verifies `store_challenge` and single-use `consume_challenge`
/// across all three [`PendingChallenge`] variants, duplicate [`carozo::ChallengeId`]
/// refusal without overwrite, exclusive expiration (`now >= expires_at`),
/// explicit `now` expiry sweep on write, a six-caller concurrent barrier race
/// on `consume_challenge`, and lazy-future deferral.
///
/// # Security Invariant
///
/// This suite reads no wall clock, prints no secret challenge material on
/// failure, and synchronizes concurrent callers through [`Barrier`].
///
/// # Panics
///
/// Panics when the store reports an unexpected fault or violates any challenge
/// single-use, expiration, expiry-sweep, or lazy-future invariant.
pub async fn challenge_store(store: &dyn ChallengeStore, now: Timestamp) {
    let runtime = Handle::current();
    let expires = at(now, 60_000);
    let pid = principal_id();

    // 1. All three PendingChallenge variants round-trip and refuse duplicate ChallengeId.
    let totp_challenge = PendingChallenge::TotpEnrollment {
        principal: pid.clone(),
        algorithm: TotpHash::Sha256,
        secret: TotpSecret::from_bytes(vec![0x7c_u8; 32]).expect("valid 32-byte TOTP secret"),
    };
    let reg_challenge = PendingChallenge::WebAuthnRegistration {
        principal: pid.clone(),
        challenge: WebAuthnChallenge::from_bytes([0x81_u8; 32]),
    };
    let auth_challenge = PendingChallenge::WebAuthnAuthentication {
        parked_handle: deterministic_handle(0x91, 1),
        challenge: WebAuthnChallenge::from_bytes([0x82_u8; 32]),
    };

    for (index, variant) in [totp_challenge, reg_challenge, auth_challenge]
        .into_iter()
        .enumerate()
    {
        let id = challenge_id(0xa0, index as u32);
        assert_eq!(
            require_send(store.store_challenge(id.clone(), variant.clone(), now, expires))
                .await
                .expect("storing a fresh challenge answers without a fault"),
            Creation::Created,
            "fresh challenge variant {index} must store cleanly"
        );
        assert_eq!(
            require_send(store.store_challenge(id.clone(), variant.clone(), now, expires))
                .await
                .expect("storing a duplicate challenge id answers without a fault"),
            Creation::Duplicate,
            "duplicate challenge id must report Creation::Duplicate"
        );
        assert_eq!(
            require_send(store.consume_challenge(id.clone(), now))
                .await
                .expect("consuming a live challenge answers without a fault"),
            Some(variant),
            "consume_challenge must return the exact stored PendingChallenge"
        );
        assert_eq!(
            require_send(store.consume_challenge(id, now))
                .await
                .expect("re-consuming a spent challenge answers without a fault"),
            None,
            "a spent challenge must return None on subsequent consumption"
        );
    }

    // 2. Expired challenges (now == expires_at and now > expires_at) return None.
    let near_expiry = at(now, 5_000);
    let boundary_id = challenge_id(0xa1, 1);
    let past_id = challenge_id(0xa1, 2);
    let expiring_variant = PendingChallenge::WebAuthnRegistration {
        principal: pid.clone(),
        challenge: WebAuthnChallenge::from_bytes([0x83_u8; 32]),
    };
    assert_eq!(
        require_send(store.store_challenge(
            boundary_id.clone(),
            expiring_variant.clone(),
            now,
            near_expiry,
        ))
        .await
        .expect("storing boundary-expiring challenge succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.consume_challenge(boundary_id, near_expiry))
            .await
            .expect("consuming at exact expiry answers without a fault"),
        None,
        "a challenge at now == expires_at must return None"
    );

    assert_eq!(
        require_send(store.store_challenge(
            past_id.clone(),
            expiring_variant.clone(),
            now,
            near_expiry,
        ))
        .await
        .expect("storing past-expiring challenge succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.consume_challenge(past_id, at(near_expiry, 1)))
            .await
            .expect("consuming past expiry answers without a fault"),
        None,
        "a challenge at now > expires_at must return None"
    );

    // 3. Explicit `now` expiry sweep on store_challenge with no intervening consume.
    let sweep_id = challenge_id(0xa1, 3);
    let replacement = PendingChallenge::WebAuthnRegistration {
        principal: pid,
        challenge: WebAuthnChallenge::from_bytes([0x85_u8; 32]),
    };
    assert_eq!(
        require_send(store.store_challenge(sweep_id.clone(), expiring_variant, now, near_expiry))
            .await
            .expect("storing sweep challenge succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(store.store_challenge(
            sweep_id.clone(),
            replacement.clone(),
            before(near_expiry, 1),
            expires,
        ))
        .await
        .expect("duplicate store_challenge before expiry answers without a fault"),
        Creation::Duplicate,
        "store_challenge must refuse replacing a live challenge strictly before expiry"
    );
    assert_eq!(
        require_send(store.store_challenge(
            sweep_id.clone(),
            replacement.clone(),
            near_expiry,
            expires,
        ))
        .await
        .expect("store_challenge at exact expiry answers without a fault"),
        Creation::Created,
        "store_challenge must sweep an expired entry purely from the explicit now parameter"
    );
    assert_eq!(
        require_send(store.consume_challenge(sweep_id, near_expiry))
            .await
            .expect("consuming swept challenge answers without a fault"),
        Some(replacement),
        "consume_challenge must return the replacement challenge stored after expiry sweep"
    );

    // 4. Six-caller barrier race on consume_challenge: exactly 1 Some(challenge), 5 None.
    {
        let race_id = challenge_id(0xa2, 1);
        let race_challenge = PendingChallenge::WebAuthnAuthentication {
            parked_handle: deterministic_handle(0x92, 1),
            challenge: WebAuthnChallenge::from_bytes([0x84_u8; 32]),
        };
        assert_eq!(
            require_send(store.store_challenge(
                race_id.clone(),
                race_challenge.clone(),
                now,
                expires,
            ))
            .await
            .expect("storing race challenge succeeds"),
            Creation::Created
        );

        let barrier = Barrier::new(CALLERS);
        let mut found = 0_u32;
        let mut empty = 0_u32;
        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for _ in 0..CALLERS {
                let runtime = &runtime;
                let barrier = &barrier;
                let id = race_id.clone();
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(store.consume_challenge(id, now)))
                        .expect("concurrent consume_challenge answers without a fault")
                }));
            }
            for thread in threads {
                match thread.join().expect("challenge race caller completes") {
                    Some(consumed) => {
                        assert_eq!(
                            consumed, race_challenge,
                            "the winning caller must receive the exact stored challenge"
                        );
                        found += 1;
                    }
                    None => empty += 1,
                }
            }
        });
        assert_eq!(
            (found, empty),
            (1, CALLERS as u32 - 1),
            "exactly one concurrent caller must consume the challenge and five must receive None"
        );
    }

    challenge_store_lazy_future(store, now, 0xe3).await;
}
