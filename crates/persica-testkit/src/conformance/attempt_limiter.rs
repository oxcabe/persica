//! Conformance suites for [`AttemptLimiter`].

use std::sync::Barrier;

use carozo::{AttemptLimiter, Attempts, Lifetime, LockoutPolicy, PrincipalName, Timestamp};
use tokio::runtime::Handle;

use super::helpers::{MAX_LIMIT, ROUNDS, at, before, require_send};
use super::lazy::attempt_limiter_lazy_future;

/// The offset that separates concurrent attempt-limiter names from sequential
/// ones.
const ROUND_NAME_BASE: u32 = 100_000;

/// Asserts the contract of an [`AttemptLimiter`].
///
/// This suite verifies window exhaustion, isolation between principals on both
/// `attempt` and `clear`, reset at the reported boundary, immunity to backwards
/// timestamps during an active lockout, and concurrent multi-thread admission
/// bounded exactly at `limit`.
///
/// # Security Invariant
///
/// Every assertion inspects the closed [`Attempts`] enum and never reads a
/// remaining count. The suite reads no wall clock and supplies `now` explicitly.
///
/// # Panics
///
/// Panics when `limit` is zero or exceeds `MAX_LIMIT` (64), when `window` is zero,
/// when the limiter reports an outage, or when any limit invariant fails.
pub async fn attempt_limiter(
    limiter: &dyn AttemptLimiter,
    name: PrincipalName,
    limit: u32,
    window: Lifetime,
    now: Timestamp,
) {
    assert!(
        (1..=MAX_LIMIT).contains(&limit),
        "the suite requires a limit between 1 and {MAX_LIMIT}"
    );
    assert!(
        window.as_millis() > 0,
        "the suite requires a positive window"
    );

    attempt_limiter_window_and_isolation(limiter, &name, limit, window, now).await;
    attempt_limiter_backwards_clock(limiter, &name, limit, now).await;
    attempt_limiter_concurrent(limiter, &name, limit, now).await;
    let lazy_name = derived_name(&name, 888);
    attempt_limiter_lazy_future(limiter, &lazy_name, limit, now).await;
}

/// Asserts [`AttemptLimiter`] conformance against a [`LockoutPolicy`] whose
/// counting window and lockout cooldown duration can differ.
///
/// Verifies that non-exhausted failures expire after `policy.window()` without
/// triggering lockout, while reaching `policy.max_attempts()` locks out for the
/// full `policy.lockout_duration()`.
pub async fn attempt_limiter_with_policy(
    limiter: &dyn AttemptLimiter,
    name: PrincipalName,
    policy: LockoutPolicy,
    now: Timestamp,
) {
    attempt_limiter(
        limiter,
        name.clone(),
        policy.max_attempts(),
        policy.lockout_duration(),
        now,
    )
    .await;

    if policy.max_attempts() >= 2 {
        let partial_name = derived_name(&name, 777);
        require_send(limiter.clear(partial_name.clone()))
            .await
            .expect("clearing the partial-window name succeeds");
        for _ in 0..(policy.max_attempts() - 1) {
            assert_eq!(
                require_send(limiter.attempt(partial_name.clone(), now))
                    .await
                    .expect("partial attempt succeeds"),
                Attempts::Permitted
            );
        }
        let after_window = at(now, policy.window().as_millis());
        for step in 0..policy.max_attempts() {
            assert_eq!(
                require_send(limiter.attempt(partial_name.clone(), after_window))
                    .await
                    .expect("attempt after counting window rollover succeeds"),
                Attempts::Permitted,
                "counting window rollover must reset partial failures before attempt {step}"
            );
        }
        assert!(matches!(
            require_send(limiter.attempt(partial_name.clone(), after_window))
                .await
                .expect("attempt past rolled limit answers without fault"),
            Attempts::Exhausted { until }
                if until == at(after_window, policy.lockout_duration().as_millis())
        ));
        require_send(limiter.clear(partial_name))
            .await
            .expect("clearing partial-window name succeeds");
    }
}

/// Verifies window exhaustion, boundary reset, and per-principal isolation on
/// `attempt` and `clear`.
async fn attempt_limiter_window_and_isolation(
    limiter: &dyn AttemptLimiter,
    name: &PrincipalName,
    limit: u32,
    window: Lifetime,
    now: Timestamp,
) {
    let span = i64::try_from(window.as_millis()).expect("the window fits in i64 milliseconds");

    require_send(limiter.clear(name.clone()))
        .await
        .expect("clearing the name succeeds");
    let until = exhaust(limiter, name, limit, now).await;
    assert!(
        until.as_millis() > now.as_millis(),
        "an exhausted window must report an instant strictly after now"
    );
    assert!(
        until.as_millis() <= now.as_millis() + span,
        "an exhausted window must report an instant inside the configured window"
    );
    assert_eq!(
        require_send(limiter.attempt(name.clone(), now))
            .await
            .expect("a refused attempt answers without a fault"),
        Attempts::Exhausted { until },
        "a refused attempt must not extend the reported lockout instant"
    );

    let other = derived_name(name, 0);
    require_send(limiter.clear(other.clone()))
        .await
        .expect("clearing the second name succeeds");
    let other_until = exhaust(limiter, &other, limit, now).await;

    require_send(limiter.clear(name.clone()))
        .await
        .expect("clearing the primary name succeeds");
    assert_eq!(
        require_send(limiter.attempt(other.clone(), now))
            .await
            .expect("checking the second name answers without a fault"),
        Attempts::Exhausted { until: other_until },
        "clearing one principal must not clear another principal's lockout"
    );
    require_send(limiter.clear(other))
        .await
        .expect("clearing the second name succeeds");

    let until = exhaust(limiter, name, limit, now).await;
    assert_eq!(
        require_send(limiter.attempt(name.clone(), before(until, 1)))
            .await
            .expect("an attempt one millisecond before expiry answers without a fault"),
        Attempts::Exhausted { until },
        "an attempt one millisecond before the reported instant must remain refused"
    );
    for step in 0..limit {
        assert_eq!(
            require_send(limiter.attempt(name.clone(), until))
                .await
                .expect("an attempt at the reset boundary answers without a fault"),
            Attempts::Permitted,
            "the reset window must admit attempt {step} of {limit}"
        );
    }
    assert!(
        matches!(
            require_send(limiter.attempt(name.clone(), until))
                .await
                .expect("the attempt after the reset limit answers without a fault"),
            Attempts::Exhausted { .. }
        ),
        "the reset window must refuse the attempt after its limit"
    );

    require_send(limiter.clear(name.clone()))
        .await
        .expect("clearing the name succeeds");
    let _ = exhaust(limiter, name, limit, now).await;
    let after = at(now, window.as_millis());
    for step in 0..limit {
        assert_eq!(
            require_send(limiter.attempt(name.clone(), after))
                .await
                .expect("an attempt after one full window answers without a fault"),
            Attempts::Permitted,
            "one full window after exhaustion must admit attempt {step} of {limit}"
        );
    }
}

/// Verifies that a backwards clock timestamp (`now < window_start`) does not
/// reset an active lockout.
async fn attempt_limiter_backwards_clock(
    limiter: &dyn AttemptLimiter,
    name: &PrincipalName,
    limit: u32,
    now: Timestamp,
) {
    let isolated = derived_name(name, 1);
    require_send(limiter.clear(isolated.clone()))
        .await
        .expect("clearing the isolated name succeeds");
    let until = exhaust(limiter, &isolated, limit, now).await;
    let earlier = before(now, 1_000);
    let verdict = require_send(limiter.attempt(isolated.clone(), earlier))
        .await
        .expect("an attempt with an earlier timestamp answers without a fault");
    assert_eq!(
        verdict,
        Attempts::Exhausted { until },
        "a backwards timestamp must not reset an active lockout"
    );
    require_send(limiter.clear(isolated))
        .await
        .expect("clearing the isolated name succeeds");
}

/// Verifies that concurrent attempts on one principal admit exactly `limit` of
/// `limit + 4` simultaneous callers.
async fn attempt_limiter_concurrent(
    limiter: &dyn AttemptLimiter,
    name: &PrincipalName,
    limit: u32,
    now: Timestamp,
) {
    let runtime = Handle::current();
    for round in 0..ROUNDS {
        let round_name = derived_name(name, ROUND_NAME_BASE + round);
        require_send(limiter.clear(round_name.clone()))
            .await
            .expect("clearing the round name succeeds");
        let callers = limit as usize + 4;
        let barrier = Barrier::new(callers);
        let mut permitted = 0_u32;
        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(callers);
            for _ in 0..callers {
                let runtime = &runtime;
                let barrier = &barrier;
                let round_name = round_name.clone();
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(limiter.attempt(round_name, now)))
                        .expect("a concurrent attempt answers without a fault")
                }));
            }
            for thread in threads {
                if matches!(
                    thread.join().expect("the caller completes"),
                    Attempts::Permitted
                ) {
                    permitted += 1;
                }
            }
        });
        assert_eq!(
            permitted, limit,
            "round {round}: one window must admit exactly {limit} simultaneous attempts"
        );
    }
}

/// Exhausts the attempt window for `name` and returns the reported lockout
/// instant.
async fn exhaust(
    limiter: &dyn AttemptLimiter,
    name: &PrincipalName,
    limit: u32,
    now: Timestamp,
) -> Timestamp {
    for step in 0..limit {
        let verdict = require_send(limiter.attempt(name.clone(), now))
            .await
            .expect("the limiter answers an attempt");
        assert_eq!(
            verdict,
            Attempts::Permitted,
            "the window admits attempt {step} of {limit}"
        );
    }
    match require_send(limiter.attempt(name.clone(), now))
        .await
        .expect("the limiter answers the attempt after the limit")
    {
        Attempts::Exhausted { until } => until,
        _ => panic!("the window admitted attempt {limit} instead of refusing it"),
    }
}

/// Returns a principal name distinct from `base` and scoped to `round`.
fn derived_name(base: &PrincipalName, round: u32) -> PrincipalName {
    let candidates = [
        format!("conformance-attempt-{round}"),
        format!("conformance-other-{round}"),
    ];
    candidates
        .iter()
        .filter_map(|candidate| PrincipalName::parse(candidate).ok())
        .find(|candidate| candidate != base)
        .expect("the suite derives a name that differs from the base name")
}
