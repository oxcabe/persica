//! Bounded sharded in-memory implementation of [`carozo::QuotaLimiter`].
//!
//! Tracks post-authentication per-client token issuance budgets in fixed
//! 60-second windows keyed by [`carozo::ClientIdentifier`].

use core::hash::BuildHasher as _;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::sync::{Mutex, PoisonError};

use carozo::{
    ClientIdentifier, Lifetime, PortFuture, QuotaLimiter, QuotaOutcome, Timestamp, Unavailable,
};

/// Capability name reported when the quota limiter rejects a write under
/// capacity exhaustion.
const QUOTA_CAPABILITY: &str = "quota_limiter";

/// Number of independent lock shards partitioning tracked client windows.
const SHARD_COUNT: usize = 16;

/// Maximum number of distinct clients tracked concurrently across all shards.
pub const MAX_TRACKED_CLIENTS: usize = 4_096;

/// Maximum number of tracked clients permitted inside one shard.
const SHARD_CAPACITY: usize = MAX_TRACKED_CLIENTS / SHARD_COUNT;

/// Fixed per-client quota window duration, in milliseconds (60 seconds).
const QUOTA_WINDOW_MS: i64 = 60_000;

/// Fixed 60-second window counter for one authenticated client.
struct ClientWindow {
    started_at_ms: i64,
    count: u32,
}

/// Bounded sharded post-authentication per-client token issuance quota limiter.
///
/// # Security Invariant
///
/// Invoked strictly after cryptographic client authentication succeeds inside
/// `carozo`, so unauthenticated callers presenting spoofed client
/// identifiers cannot consume slots or exhaust a victim's quota. Tracks at
/// most [`MAX_TRACKED_CLIENTS`] active client windows across 16 independent
/// lock shards, uses only caller-supplied [`Timestamp`] values with zero
/// ambient clock reads, and defers all state mutations until the returned
/// future is polled.
pub struct MemoryQuotaLimiter {
    shard_hasher: RandomState,
    shards: [Mutex<HashMap<ClientIdentifier, ClientWindow>>; SHARD_COUNT],
}

impl MemoryQuotaLimiter {
    /// Creates an empty sharded per-client quota limiter.
    #[must_use]
    pub fn new() -> MemoryQuotaLimiter {
        MemoryQuotaLimiter {
            shard_hasher: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }

    /// Selects a per-instance randomized shard index in `0..SHARD_COUNT` for
    /// `client`.
    fn shard_index(&self, client: &ClientIdentifier) -> usize {
        (self.shard_hasher.hash_one(client) as usize) % SHARD_COUNT
    }
}

impl Default for MemoryQuotaLimiter {
    fn default() -> MemoryQuotaLimiter {
        MemoryQuotaLimiter::new()
    }
}

impl QuotaLimiter for MemoryQuotaLimiter {
    fn check_token_issuance(
        &self,
        client: ClientIdentifier,
        limit_per_minute: u32,
        now: Timestamp,
    ) -> PortFuture<'_, QuotaOutcome> {
        Box::pin(async move {
            if limit_per_minute == 0 {
                return Ok(QuotaOutcome::Exceeded {
                    retry_after: Lifetime::from_millis(QUOTA_WINDOW_MS as u64),
                });
            }

            let now_ms = now.as_millis();
            let shard_idx = self.shard_index(&client);
            let mut map = self.shards[shard_idx]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);

            if let Some(window) = map.get_mut(&client) {
                let window_end_ms = window.started_at_ms.saturating_add(QUOTA_WINDOW_MS);
                if now_ms < window_end_ms {
                    if window.count < limit_per_minute {
                        window.count += 1;
                        return Ok(QuotaOutcome::Permitted);
                    }
                    let remaining_ms = window_end_ms.saturating_sub(now_ms).max(1) as u64;
                    return Ok(QuotaOutcome::Exceeded {
                        retry_after: Lifetime::from_millis(remaining_ms),
                    });
                }
                // Window elapsed; reset atomically.
                window.started_at_ms = now_ms;
                window.count = 1;
                return Ok(QuotaOutcome::Permitted);
            }

            if map.len() >= SHARD_CAPACITY {
                map.retain(|_, window| {
                    let end = window.started_at_ms.saturating_add(QUOTA_WINDOW_MS);
                    now_ms < end
                });
                if map.len() >= SHARD_CAPACITY {
                    return Err(Unavailable::new(QUOTA_CAPABILITY));
                }
            }

            map.insert(
                client,
                ClientWindow {
                    started_at_ms: now_ms,
                    count: 1,
                },
            );
            Ok(QuotaOutcome::Permitted)
        })
    }
}
