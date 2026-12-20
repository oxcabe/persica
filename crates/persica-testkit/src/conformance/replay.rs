//! Conformance suite for [`ReplayStore`].

use std::sync::Barrier;

use carozo::{ReplayJtiKind, ReplayOutcome, ReplayStore, Timestamp};
use tokio::runtime::Handle;

use super::helpers::{CALLERS, at, replay_jti_hash, require_send};
use super::lazy::replay_store_lazy_future;

/// Asserts the contract of a [`ReplayStore`] capability.
///
/// This suite verifies sequential and six-caller concurrent barrier races for
/// `consume_replay_jti` across [`ReplayJtiKind::ClientAssertion`],
/// [`ReplayJtiKind::DpopProof`], and [`ReplayJtiKind::ExternalAssertion`],
/// exact expiry replacement at `now == expires_at`, and lazy-future deferral.
///
/// # Security Invariant
///
/// Every `jti` crosses the storage boundary strictly as a one-way
/// [`carozo::ReplayJtiHash`] digest. Under six-caller contention, at most one caller
/// receives [`ReplayOutcome::Accepted`] for any live `jti` window.
///
/// # Panics
///
/// Panics when the store reports an unexpected fault or violates any replay
/// tracking or lazy-future invariant.
pub async fn replay_store(store: &dyn ReplayStore, now: Timestamp) {
    let runtime = Handle::current();

    // 1. Sequential semantics for ClientAssertion and DpopProof.
    let ca_jti = replay_jti_hash(0xd1, 1);
    let ca_exp_1 = at(now, 30_000);
    let ca_exp_2 = at(now, 90_000);
    let ca_exp_3 = at(now, 150_000);

    assert_eq!(
        require_send(store.consume_replay_jti(
            ReplayJtiKind::ClientAssertion,
            ca_jti,
            now,
            ca_exp_1,
        ))
        .await
        .expect("first ClientAssertion jti answers without a fault"),
        ReplayOutcome::Accepted
    );
    assert_eq!(
        require_send(store.consume_replay_jti(
            ReplayJtiKind::ClientAssertion,
            ca_jti,
            at(now, 29_999),
            ca_exp_1,
        ))
        .await
        .expect("replayed ClientAssertion jti answers without a fault"),
        ReplayOutcome::Replayed,
        "replaying a ClientAssertion jti while now < expires_at must return Replayed"
    );
    assert_eq!(
        require_send(store.consume_replay_jti(
            ReplayJtiKind::ClientAssertion,
            ca_jti,
            ca_exp_1,
            ca_exp_2,
        ))
        .await
        .expect("expired ClientAssertion jti at exact boundary answers without a fault"),
        ReplayOutcome::Accepted,
        "ClientAssertion jti at now == expires_at must be accepted and extend expiry"
    );
    assert_eq!(
        require_send(store.consume_replay_jti(
            ReplayJtiKind::ClientAssertion,
            ca_jti,
            at(now, 60_000),
            ca_exp_3,
        ))
        .await
        .expect("replayed extended ClientAssertion jti answers without a fault"),
        ReplayOutcome::Replayed,
        "replaying inside the extended window must return Replayed"
    );
    assert_eq!(
        require_send(store.consume_replay_jti(
            ReplayJtiKind::ClientAssertion,
            ca_jti,
            at(ca_exp_2, 1),
            ca_exp_3,
        ))
        .await
        .expect("ClientAssertion jti past expiry answers without a fault"),
        ReplayOutcome::Accepted
    );

    let dpop_jti = replay_jti_hash(0xd1, 2);
    let dpop_exp_1 = at(now, 30_000);
    let dpop_exp_2 = at(now, 90_000);
    assert_eq!(
        require_send(
            store.consume_replay_jti(ReplayJtiKind::DpopProof, dpop_jti, now, dpop_exp_1,)
        )
        .await
        .expect("first DpopProof jti answers without a fault"),
        ReplayOutcome::Accepted
    );
    assert_eq!(
        require_send(store.consume_replay_jti(
            ReplayJtiKind::DpopProof,
            dpop_jti,
            at(now, 10_000),
            dpop_exp_1,
        ))
        .await
        .expect("replayed DpopProof jti answers without a fault"),
        ReplayOutcome::Replayed
    );
    assert_eq!(
        require_send(store.consume_replay_jti(
            ReplayJtiKind::DpopProof,
            dpop_jti,
            dpop_exp_1,
            dpop_exp_2,
        ))
        .await
        .expect("expired DpopProof jti answers without a fault"),
        ReplayOutcome::Accepted
    );

    let ext_jti = replay_jti_hash(0xd1, 3);
    let ext_exp_1 = at(now, 30_000);
    let ext_exp_2 = at(now, 90_000);
    assert_eq!(
        require_send(store.consume_replay_jti(
            ReplayJtiKind::ExternalAssertion,
            ext_jti,
            now,
            ext_exp_1,
        ))
        .await
        .expect("first ExternalAssertion jti answers without a fault"),
        ReplayOutcome::Accepted
    );
    assert_eq!(
        require_send(store.consume_replay_jti(
            ReplayJtiKind::ExternalAssertion,
            ext_jti,
            at(now, 10_000),
            ext_exp_1,
        ))
        .await
        .expect("replayed ExternalAssertion jti answers without a fault"),
        ReplayOutcome::Replayed
    );
    assert_eq!(
        require_send(store.consume_replay_jti(
            ReplayJtiKind::ExternalAssertion,
            ext_jti,
            ext_exp_1,
            ext_exp_2,
        ))
        .await
        .expect("expired ExternalAssertion jti answers without a fault"),
        ReplayOutcome::Accepted
    );

    // 2. Six-caller barrier races for ClientAssertion, DpopProof, and
    //    ExternalAssertion (fresh insert and expired replacement).
    for (kind_idx, kind) in [
        ReplayJtiKind::ClientAssertion,
        ReplayJtiKind::DpopProof,
        ReplayJtiKind::ExternalAssertion,
    ]
    .into_iter()
    .enumerate()
    {
        for round in 0..4_u32 {
            let digest = replay_jti_hash(0xd2 + kind_idx as u8, round);
            let exp_1 = at(now, 60_000);

            let barrier = Barrier::new(CALLERS);
            let mut accepted = 0_u32;
            let mut replayed = 0_u32;
            std::thread::scope(|scope| {
                let mut threads = Vec::with_capacity(CALLERS);
                for _ in 0..CALLERS {
                    let runtime = &runtime;
                    let barrier = &barrier;
                    threads.push(scope.spawn(move || {
                        barrier.wait();
                        runtime
                            .block_on(require_send(
                                store.consume_replay_jti(kind, digest, now, exp_1),
                            ))
                            .expect("concurrent consume_replay_jti answers without a fault")
                    }));
                }
                for thread in threads {
                    match thread.join().expect("replay jti race caller completes") {
                        ReplayOutcome::Accepted => accepted += 1,
                        ReplayOutcome::Replayed => replayed += 1,
                        other => {
                            panic!("unexpected concurrent consume_replay_jti outcome: {other:?}")
                        }
                    }
                }
            });
            assert_eq!(
                (accepted, replayed),
                (1, CALLERS as u32 - 1),
                "{kind} round {round}: exactly one caller must be Accepted and five must be Replayed"
            );

            // Race again at exact expiry (`now == exp_1`) to exercise concurrent replacement.
            let exp_2 = at(exp_1, 60_000);
            let barrier = Barrier::new(CALLERS);
            let mut replace_accepted = 0_u32;
            let mut replace_replayed = 0_u32;
            std::thread::scope(|scope| {
                let mut threads = Vec::with_capacity(CALLERS);
                for _ in 0..CALLERS {
                    let runtime = &runtime;
                    let barrier = &barrier;
                    threads.push(scope.spawn(move || {
                        barrier.wait();
                        runtime
                            .block_on(require_send(
                                store.consume_replay_jti(kind, digest, exp_1, exp_2),
                            ))
                            .expect("concurrent expired replay replacement answers without a fault")
                    }));
                }
                for thread in threads {
                    match thread
                        .join()
                        .expect("expired replacement race caller completes")
                    {
                        ReplayOutcome::Accepted => replace_accepted += 1,
                        ReplayOutcome::Replayed => replace_replayed += 1,
                        other => {
                            panic!("unexpected replacement consume_replay_jti outcome: {other:?}")
                        }
                    }
                }
            });
            assert_eq!(
                (replace_accepted, replace_replayed),
                (1, CALLERS as u32 - 1),
                "{kind} round {round} expired replacement: exactly one caller must be Accepted and five Replayed"
            );
        }
    }

    replay_store_lazy_future(store, now, 0xe7).await;
}
