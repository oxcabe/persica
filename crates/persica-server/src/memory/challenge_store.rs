//! In-memory implementation of [`carozo::ChallengeStore`].
//!
//! Stores short-lived, single-use interactive MFA and passkey ceremony
//! challenges in a bounded map behind its own mutex, sweeping expired entries
//! directly against the explicit `now` supplied to
//! [`ChallengeStore::store_challenge`].

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use carozo::{
    ChallengeId, ChallengeStore, Creation, PendingChallenge, PortFuture, Timestamp, Unavailable,
};

/// Capability name reported when the ceremony challenge store cannot accept a
/// write.
const CHALLENGE_CAPABILITY: &str = "challenge_store";

/// The largest number of pending ceremony challenges held in memory at one
/// time.
///
/// Follows the sweep-then-refuse capacity policy and never evicts live
/// challenges.
pub const MAX_CHALLENGES: usize = 16_384;

/// A pending MFA or passkey ceremony challenge paired with its expiry instant.
struct StoredChallenge {
    challenge: PendingChallenge,
    expires_at: Timestamp,
}

/// Reports whether an entry expiring at `expires_at` is live at `now`.
const fn is_live(now: Timestamp, expires_at: Timestamp) -> bool {
    now.as_millis() < expires_at.as_millis()
}

/// Bounded in-memory ceremony challenge store implementing
/// [`carozo::ChallengeStore`].
///
/// # Security Invariant
///
/// Holds at most [`MAX_CHALLENGES`] entries behind its own lock. Every method
/// returns a lazy future that commits atomically inside one lock acquisition.
/// Expired entries at the same identifier are swept using the explicit `now`
/// supplied to [`ChallengeStore::store_challenge`], while live duplicates
/// return [`Creation::Duplicate`] without overwriting.
pub struct MemoryChallengeStore {
    challenges: Mutex<HashMap<ChallengeId, StoredChallenge>>,
}

impl MemoryChallengeStore {
    /// Creates an empty ceremony challenge store.
    #[must_use]
    pub fn new() -> MemoryChallengeStore {
        MemoryChallengeStore {
            challenges: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the number of pending ceremony challenges currently held.
    ///
    /// # Security Invariant
    ///
    /// Reports only a count and exposes no challenge material.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Reports whether the store holds zero pending ceremony challenges.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<ChallengeId, StoredChallenge>> {
        self.challenges
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for MemoryChallengeStore {
    fn default() -> MemoryChallengeStore {
        MemoryChallengeStore::new()
    }
}

impl ChallengeStore for MemoryChallengeStore {
    fn store_challenge(
        &self,
        id: ChallengeId,
        challenge: PendingChallenge,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut challenges = self.lock();
            if challenges
                .get(&id)
                .is_some_and(|entry| !is_live(now, entry.expires_at))
            {
                challenges.remove(&id);
            }

            if challenges.contains_key(&id) {
                Ok(Creation::Duplicate)
            } else {
                if challenges.len() >= MAX_CHALLENGES {
                    challenges.retain(|_, entry| is_live(now, entry.expires_at));
                }
                if challenges.len() >= MAX_CHALLENGES {
                    Err(Unavailable::new(CHALLENGE_CAPABILITY))
                } else {
                    challenges.insert(
                        id,
                        StoredChallenge {
                            challenge,
                            expires_at,
                        },
                    );
                    Ok(Creation::Created)
                }
            }
        })
    }

    fn consume_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> PortFuture<'_, Option<PendingChallenge>> {
        Box::pin(async move {
            let mut challenges = self.lock();
            match challenges.remove(&id) {
                Some(entry) if is_live(now, entry.expires_at) => Ok(Some(entry.challenge)),
                _ => Ok(None),
            }
        })
    }
}
