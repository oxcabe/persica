//! In-memory implementation of [`carozo::ReplayStore`].
//!
//! Tracks single-use `private_key_jwt` assertion and DPoP proof `jti` digests
//! in a bounded map behind its own mutex, sweeping expired entries directly
//! against the explicit `now` supplied to [`ReplayStore::consume_replay_jti`].

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use carozo::{
    PortFuture, ReplayJtiHash, ReplayJtiKind, ReplayOutcome, ReplayStore, Timestamp, Unavailable,
};

/// Capability name reported when the replay store cannot accept a write.
const REPLAY_CAPABILITY: &str = "replay_store";

/// The largest number of live single-use assertion or proof `jti` digests held
/// in memory at one time.
pub const MAX_REPLAY_JTIS: usize = 65_536;

/// Stored single-use replay entry.
struct ReplayEntry {
    _kind: ReplayJtiKind,
    expires_at: Timestamp,
}

/// Bounded in-memory replay store implementing [`carozo::ReplayStore`].
///
/// # Security Invariant
///
/// Holds only one-way [`ReplayJtiHash`] digests behind its own lock up to
/// [`MAX_REPLAY_JTIS`]. Every check returns a lazy future that commits
/// atomically inside one lock acquisition, so concurrent submissions of the
/// same `jti` before expiry succeed at most once.
pub struct MemoryReplayStore {
    entries: Mutex<HashMap<ReplayJtiHash, ReplayEntry>>,
}

impl MemoryReplayStore {
    /// Creates an empty single-use replay store.
    #[must_use]
    pub fn new() -> MemoryReplayStore {
        MemoryReplayStore {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the number of replay digests currently stored in memory.
    ///
    /// # Security Invariant
    ///
    /// Reports only a count and exposes no stored digests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Reports whether the store holds zero replay digests.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<ReplayJtiHash, ReplayEntry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for MemoryReplayStore {
    fn default() -> MemoryReplayStore {
        MemoryReplayStore::new()
    }
}

impl ReplayStore for MemoryReplayStore {
    fn consume_replay_jti(
        &self,
        kind: ReplayJtiKind,
        digest: ReplayJtiHash,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, ReplayOutcome> {
        Box::pin(async move {
            let mut entries = self.lock();
            if let Some(existing) = entries.get(&digest) {
                if existing.expires_at.as_millis() > now.as_millis() {
                    return Ok(ReplayOutcome::Replayed);
                }
                entries.insert(
                    digest,
                    ReplayEntry {
                        _kind: kind,
                        expires_at,
                    },
                );
                return Ok(ReplayOutcome::Accepted);
            }
            if entries.len() >= MAX_REPLAY_JTIS {
                entries.retain(|_, entry| entry.expires_at.as_millis() > now.as_millis());
                if entries.len() >= MAX_REPLAY_JTIS {
                    return Err(Unavailable::new(REPLAY_CAPABILITY));
                }
            }
            entries.insert(
                digest,
                ReplayEntry {
                    _kind: kind,
                    expires_at,
                },
            );
            Ok(ReplayOutcome::Accepted)
        })
    }
}
