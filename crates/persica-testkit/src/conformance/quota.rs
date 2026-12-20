//! Conformance suite for [`QuotaLimiter`].

use std::sync::Barrier;

use carozo::{ClientId, ClientIdentifier, QuotaLimiter, QuotaOutcome, Timestamp};
use tokio::runtime::Handle;

use super::helpers::{CALLERS, at, before, cimd_client_identifier, require_send};
use super::lazy::quota_limiter_lazy_future;

/// Asserts the contract of a [`QuotaLimiter`] capability.
///
/// This suite verifies sequential permitting up to `limit_per_minute`,
/// refusal with a strictly positive `retry_after` delay once the budget is
/// exhausted, per-client isolation across both [`ClientIdentifier::Registered`]
/// and [`ClientIdentifier::MetadataUrl`], backward-clock resilience within an
/// active window, 60-second window reset driven strictly by explicit `now`,
/// six-caller concurrent barrier races, and lazy-future deferral.
///
/// # Security Invariant
///
/// Every window calculation depends strictly on caller-supplied [`Timestamp`]
/// values with zero ambient clock reads. Stepping `now` backwards inside an
/// active window never resets the counter. Under six-caller contention with a
/// budget of two tokens per minute, at most two callers receive
/// [`QuotaOutcome::Permitted`].
///
/// # Panics
///
/// Panics when the limiter reports an unexpected fault or violates any quota,
/// isolation, backward-clock, window-reset, concurrency, or lazy-future
/// invariant.
pub async fn quota_limiter(limiter: &dyn QuotaLimiter, now: Timestamp) {
    let runtime = Handle::current();
    let client_a = ClientIdentifier::Registered(
        ClientId::parse("conformance-quota-a").expect("valid client id"),
    );
    let client_b = ClientIdentifier::Registered(
        ClientId::parse("conformance-quota-b").expect("valid client id"),
    );
    let backward_client = ClientIdentifier::Registered(
        ClientId::parse("conformance-quota-backward").expect("valid client id"),
    );
    let race_client = ClientIdentifier::Registered(
        ClientId::parse("conformance-quota-race").expect("valid client id"),
    );
    let cimd_a = cimd_client_identifier("quota-agent-a");
    let cimd_b = cimd_client_identifier("quota-agent-b");

    // 1. Sequential budget exhaustion and positive retry_after.
    for call in 1..=3_u32 {
        assert_eq!(
            require_send(limiter.check_token_issuance(client_a.clone(), 3, now))
                .await
                .expect("within-budget quota check answers without a fault"),
            QuotaOutcome::Permitted,
            "call {call} of 3 must be permitted"
        );
    }
    match require_send(limiter.check_token_issuance(client_a.clone(), 3, at(now, 1_000)))
        .await
        .expect("over-budget quota check answers without a fault")
    {
        QuotaOutcome::Exceeded { retry_after } => {
            assert!(
                retry_after.as_millis() > 0,
                "QuotaOutcome::Exceeded must carry a strictly positive retry_after delay"
            );
        }
        other => panic!("expected QuotaOutcome::Exceeded after budget exhaustion, got {other:?}"),
    }

    // 2. Client isolation: exhausting client_a leaves client_b untouched.
    assert_eq!(
        require_send(limiter.check_token_issuance(client_b, 1, at(now, 1_000)))
            .await
            .expect("isolated client quota check answers without a fault"),
        QuotaOutcome::Permitted,
        "exhausting one client's quota must not affect another client"
    );

    // 3. Window resets at now + 60_000 ms using explicit Timestamp only.
    assert_eq!(
        require_send(limiter.check_token_issuance(client_a, 3, at(now, 60_000)))
            .await
            .expect("post-window quota check answers without a fault"),
        QuotaOutcome::Permitted,
        "client quota must reset after the 60-second window elapses"
    );

    // 4. Backward clock steps never reset an active quota window.
    assert_eq!(
        require_send(limiter.check_token_issuance(backward_client.clone(), 2, now))
            .await
            .expect("first quota check answers without a fault"),
        QuotaOutcome::Permitted,
        "first check must open the active window"
    );
    assert_eq!(
        require_send(limiter.check_token_issuance(backward_client.clone(), 2, at(now, 5_000)))
            .await
            .expect("second quota check answers without a fault"),
        QuotaOutcome::Permitted,
        "second check must exhaust the budget of 2"
    );
    for backward_instant in [at(now, 2_000), before(now, 5_000), before(now, 65_000)] {
        match require_send(limiter.check_token_issuance(
            backward_client.clone(),
            2,
            backward_instant,
        ))
        .await
        .expect("backward-clock quota check answers without a fault")
        {
            QuotaOutcome::Exceeded { retry_after } => {
                assert!(
                    retry_after.as_millis() > 0,
                    "backward-clock QuotaOutcome::Exceeded must carry a positive retry_after delay"
                );
            }
            other => {
                panic!(
                    "stepping now backwards inside an active quota window must never reset the counter, got {other:?}"
                );
            }
        }
    }
    match require_send(limiter.check_token_issuance(backward_client.clone(), 2, at(now, 59_999)))
        .await
        .expect("final millisecond check answers without a fault")
    {
        QuotaOutcome::Exceeded { retry_after } => {
            assert!(
                retry_after.as_millis() >= 1,
                "final millisecond QuotaOutcome::Exceeded must report at least 1 ms retry_after"
            );
        }
        other => panic!("expected QuotaOutcome::Exceeded 1 ms before window end, got {other:?}"),
    }
    assert_eq!(
        require_send(limiter.check_token_issuance(backward_client, 2, at(now, 60_000)))
            .await
            .expect("post-window check after backward ticks answers without a fault"),
        QuotaOutcome::Permitted,
        "quota must reset once now reaches the original 60-second window boundary"
    );

    // 5. Six-caller concurrent barrier race with limit = 2: 2 Permitted, 4 Exceeded.
    let barrier = Barrier::new(CALLERS);
    let mut permitted = 0_u32;
    let mut exceeded = 0_u32;
    std::thread::scope(|scope| {
        let mut threads = Vec::with_capacity(CALLERS);
        for _ in 0..CALLERS {
            let runtime = &runtime;
            let barrier = &barrier;
            let cid = race_client.clone();
            threads.push(scope.spawn(move || {
                barrier.wait();
                runtime
                    .block_on(require_send(limiter.check_token_issuance(cid, 2, now)))
                    .expect("concurrent QuotaLimiter::check_token_issuance answers without a fault")
            }));
        }
        for thread in threads {
            match thread.join().expect("quota race caller completes") {
                QuotaOutcome::Permitted => permitted += 1,
                QuotaOutcome::Exceeded { retry_after } => {
                    assert!(
                        retry_after.as_millis() > 0,
                        "concurrent QuotaOutcome::Exceeded must report a positive retry_after"
                    );
                    exceeded += 1;
                }
                other => {
                    panic!(
                        "unexpected concurrent QuotaLimiter::check_token_issuance outcome: {other:?}"
                    )
                }
            }
        }
    });
    assert_eq!(
        (permitted, exceeded),
        (2, CALLERS as u32 - 2),
        "exactly two concurrent callers must pass a limit of 2 and four must be exceeded"
    );

    // 6. ClientIdentifier::MetadataUrl quota enforcement, isolation from
    //    registered and sibling MetadataUrl clients, and 60-second reset.
    for call in 1..=2_u32 {
        assert_eq!(
            require_send(limiter.check_token_issuance(cimd_a.clone(), 2, now))
                .await
                .expect("within-budget MetadataUrl quota check answers without a fault"),
            QuotaOutcome::Permitted,
            "MetadataUrl call {call} of 2 must be permitted"
        );
    }
    match require_send(limiter.check_token_issuance(cimd_a.clone(), 2, at(now, 1_000)))
        .await
        .expect("over-budget MetadataUrl quota check answers without a fault")
    {
        QuotaOutcome::Exceeded { retry_after } => {
            assert!(
                retry_after.as_millis() > 0,
                "MetadataUrl QuotaOutcome::Exceeded must report a positive retry_after"
            );
        }
        other => panic!("expected MetadataUrl QuotaOutcome::Exceeded, got {other:?}"),
    }
    assert_eq!(
        require_send(limiter.check_token_issuance(cimd_b, 1, at(now, 1_000)))
            .await
            .expect("sibling MetadataUrl quota check answers without a fault"),
        QuotaOutcome::Permitted,
        "exhausting one MetadataUrl client's quota must not affect another MetadataUrl client"
    );
    assert_eq!(
        require_send(limiter.check_token_issuance(cimd_a, 2, at(now, 60_000)))
            .await
            .expect("post-window MetadataUrl quota check answers without a fault"),
        QuotaOutcome::Permitted,
        "MetadataUrl quota must reset after the 60-second window elapses"
    );

    quota_limiter_lazy_future(limiter, "conformance-quota-lazy", now).await;
}
