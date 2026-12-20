//! Configurable fixed-window sign-in attempt limiter with lockout cooldowns.
//!
//! Memory growth is bounded by [`MAX_TRACKED_ATTEMPTS`], and expired windows
//! are swept periodically and on capacity pressure rather than scanning the
//! entire map on every call.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use carozo::{
    AttemptLimiter, Attempts, DEFAULT_LOCKOUT_DURATION_SECONDS, DEFAULT_LOCKOUT_MAX_ATTEMPTS,
    DEFAULT_LOCKOUT_WINDOW_SECONDS, Lifetime, LockoutPolicy, PortFuture, PrincipalName, Timestamp,
    Unavailable,
};

/// Capability name reported when the attempt limiter cannot admit a new name.
const ATTEMPT_LIMITER_CAPABILITY: &str = "attempt_limiter";

/// Default number of failed sign-in attempts admitted in one counting window.
pub const ATTEMPT_LIMIT: u32 = DEFAULT_LOCKOUT_MAX_ATTEMPTS;

/// Default counting window duration for failed sign-in attempts (60 seconds).
pub const ATTEMPT_WINDOW: Lifetime = Lifetime::from_millis(DEFAULT_LOCKOUT_WINDOW_SECONDS * 1_000);

/// Default lockout cooldown duration once failed attempts reach the threshold
/// (300 seconds).
pub const ATTEMPT_LOCKOUT_DURATION: Lifetime =
    Lifetime::from_millis(DEFAULT_LOCKOUT_DURATION_SECONDS * 1_000);

/// Largest number of submitted principal names tracked simultaneously.
pub const MAX_TRACKED_ATTEMPTS: usize = 4_096;

/// How many [`AttemptLimiter::attempt`] calls elapse between periodic sweeps of
/// expired windows when the map is below [`MAX_TRACKED_ATTEMPTS`].
pub const ATTEMPT_SWEEP_INTERVAL: u64 = 256;

/// Failure counter and optional active lockout deadline for one principal name.
struct Window {
    /// Instant of the first failure in the current counting window.
    start: Timestamp,
    /// Number of failures counted in the current window.
    failures: u32,
    /// Active lockout deadline once `failures` hits `policy.max_attempts()`.
    locked_until: Option<Timestamp>,
}

/// Synchronized attempt map and call counter.
struct State {
    windows: HashMap<PrincipalName, Window>,
    calls: u64,
}

/// An in-memory [`AttemptLimiter`] enforcing a validated [`LockoutPolicy`].
///
/// # Security Invariant
///
/// Keyed by submitted [`PrincipalName`] before directory lookup so lockouts
/// cannot act as an account oracle. Counting, window rollover, and lockout
/// deadline evaluation commit inside one lock acquisition, so concurrent
/// guesses cannot bypass `policy.max_attempts()`. Refused attempts never extend
/// `locked_until`, and backwards timestamps never clear an active lockout.
/// When live windows fill [`MAX_TRACKED_ATTEMPTS`] after sweeping expired
/// entries, attempts for untracked principal names fail closed with
/// [`Unavailable`] rather than evicting any active failure window or active
/// lockout.
pub struct MemoryAttemptLimiter {
    policy: LockoutPolicy,
    state: Mutex<State>,
}

impl MemoryAttemptLimiter {
    /// Creates a limiter enforcing [`LockoutPolicy::default`].
    #[must_use]
    pub fn new() -> MemoryAttemptLimiter {
        MemoryAttemptLimiter::with_policy(LockoutPolicy::default())
    }

    /// Creates a limiter enforcing an explicit validated [`LockoutPolicy`].
    #[must_use]
    pub fn with_policy(policy: LockoutPolicy) -> MemoryAttemptLimiter {
        MemoryAttemptLimiter {
            policy,
            state: Mutex::new(State {
                windows: HashMap::new(),
                calls: 0,
            }),
        }
    }

    /// Returns the lockout policy enforced by this limiter.
    #[must_use]
    pub const fn policy(&self) -> LockoutPolicy {
        self.policy
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn window_millis(&self) -> i64 {
        i64::try_from(self.policy.window().as_millis()).unwrap_or(i64::MAX)
    }

    fn lockout_millis(&self) -> i64 {
        i64::try_from(self.policy.lockout_duration().as_millis()).unwrap_or(i64::MAX)
    }

    fn sweep(&self, windows: &mut HashMap<PrincipalName, Window>, now: Timestamp) {
        let now_ms = now.as_millis();
        let window_ms = self.window_millis();
        windows.retain(|_, window| match window.locked_until {
            Some(until) => now_ms < until.as_millis(),
            None => now_ms < window.start.as_millis().saturating_add(window_ms),
        });
    }

    /// Returns the number of principal names currently tracked.
    #[must_use]
    pub fn tracked_names(&self) -> usize {
        self.lock().windows.len()
    }
}

impl Default for MemoryAttemptLimiter {
    fn default() -> MemoryAttemptLimiter {
        MemoryAttemptLimiter::new()
    }
}

impl AttemptLimiter for MemoryAttemptLimiter {
    fn attempt(&self, name: PrincipalName, now: Timestamp) -> PortFuture<'_, Attempts> {
        Box::pin(async move {
            let mut state = self.lock();
            state.calls = state.calls.wrapping_add(1);

            let needs_periodic_sweep = state.calls.is_multiple_of(ATTEMPT_SWEEP_INTERVAL);
            let at_capacity =
                !state.windows.contains_key(&name) && state.windows.len() >= MAX_TRACKED_ATTEMPTS;
            if needs_periodic_sweep || at_capacity {
                self.sweep(&mut state.windows, now);
            }
            if !state.windows.contains_key(&name) && state.windows.len() >= MAX_TRACKED_ATTEMPTS {
                return Err(Unavailable::new(ATTEMPT_LIMITER_CAPABILITY));
            }

            let now_ms = now.as_millis();
            let window_ms = self.window_millis();
            let lockout_ms = self.lockout_millis();
            let limit = self.policy.max_attempts();

            let entry = state.windows.entry(name).or_insert(Window {
                start: now,
                failures: 0,
                locked_until: None,
            });

            if let Some(until) = entry.locked_until {
                if now_ms < until.as_millis() {
                    return Ok(Attempts::Exhausted { until });
                }
                entry.start = now;
                entry.failures = 0;
                entry.locked_until = None;
            } else if now_ms >= entry.start.as_millis().saturating_add(window_ms) {
                entry.start = now;
                entry.failures = 0;
            }

            entry.failures += 1;
            if entry.failures >= limit {
                entry.locked_until =
                    Some(Timestamp::from_millis(now_ms.saturating_add(lockout_ms)));
            }
            Ok(Attempts::Permitted)
        })
    }

    fn clear(&self, name: PrincipalName) -> PortFuture<'_, ()> {
        Box::pin(async move {
            let mut state = self.lock();
            state.windows.remove(&name);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal_name(value: &str) -> PrincipalName {
        PrincipalName::parse(value).expect("valid principal name")
    }

    #[tokio::test]
    async fn flooding_random_usernames_cannot_evict_active_failure_window_or_lockout() {
        let limiter = MemoryAttemptLimiter::new();
        let now = Timestamp::from_millis(10_000);

        // Bring `victim` to 4/5 failures (one attempt below lockout).
        for _ in 0..(ATTEMPT_LIMIT - 1) {
            assert_eq!(
                limiter.attempt(principal_name("victim"), now).await,
                Ok(Attempts::Permitted)
            );
        }

        // Bring `locked` to full lockout (5/5 failures).
        for _ in 0..ATTEMPT_LIMIT {
            assert_eq!(
                limiter.attempt(principal_name("locked"), now).await,
                Ok(Attempts::Permitted)
            );
        }
        assert!(matches!(
            limiter.attempt(principal_name("locked"), now).await,
            Ok(Attempts::Exhausted { .. })
        ));

        // Fill every remaining slot up to MAX_TRACKED_ATTEMPTS with random usernames.
        for index in 2..MAX_TRACKED_ATTEMPTS {
            assert_eq!(
                limiter
                    .attempt(principal_name(&format!("flood-{index}")), now)
                    .await,
                Ok(Attempts::Permitted)
            );
        }
        assert_eq!(limiter.tracked_names(), MAX_TRACKED_ATTEMPTS);

        // Additional untracked usernames fail closed with Unavailable instead of evicting.
        for index in 0..16 {
            let overflow = limiter
                .attempt(principal_name(&format!("overflow-{index}")), now)
                .await;
            assert_eq!(
                overflow,
                Err(Unavailable::new(ATTEMPT_LIMITER_CAPABILITY)),
                "overflow attempt must fail closed instead of evicting tracked windows"
            );
        }
        assert_eq!(limiter.tracked_names(), MAX_TRACKED_ATTEMPTS);

        // The 4/5 failure window on `victim` survived the flood: the 5th attempt triggers lockout.
        assert_eq!(
            limiter.attempt(principal_name("victim"), now).await,
            Ok(Attempts::Permitted)
        );
        assert!(
            matches!(
                limiter.attempt(principal_name("victim"), now).await,
                Ok(Attempts::Exhausted { .. })
            ),
            "victim failure counter must survive capacity pressure"
        );

        // The active lockout on `locked` also survived the flood.
        assert!(
            matches!(
                limiter.attempt(principal_name("locked"), now).await,
                Ok(Attempts::Exhausted { .. })
            ),
            "active lockout must survive capacity pressure"
        );

        // Once the non-locked flood windows expire, capacity recovers automatically.
        let after_window = now
            .checked_add(ATTEMPT_WINDOW)
            .expect("window offset in range");
        assert_eq!(
            limiter
                .attempt(principal_name("fresh-after-expiry"), after_window)
                .await,
            Ok(Attempts::Permitted)
        );
    }
}
