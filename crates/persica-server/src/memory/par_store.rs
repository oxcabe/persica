//! In-memory implementation of [`carozo::ParStore`].
//!
//! Stores short-lived, single-use pushed authorization requests (RFC 9126) in a
//! bounded map behind its own mutex, sweeping expired entries directly against
//! the explicit `now` supplied to [`ParStore::store_par`].

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use carozo::{
    ClientIdentifier, Creation, ParHandleHash, ParLookup, ParStore, PortFuture,
    PushedAuthorization, Timestamp, Unavailable,
};

/// Capability name reported when the pushed authorization store cannot accept a
/// write.
const PAR_CAPABILITY: &str = "par_store";

/// The largest number of pending pushed authorization requests held in memory
/// at one time.
///
/// Follows the sweep-then-refuse capacity policy and never evicts live entries.
pub const MAX_PAR_REQUESTS: usize = 16_384;

/// A pending pushed authorization request paired with its expiry instant.
struct StoredParRequest {
    request: PushedAuthorization,
    expires_at: Timestamp,
}

/// Reports whether an entry expiring at `expires_at` is live at `now`.
const fn is_live(now: Timestamp, expires_at: Timestamp) -> bool {
    now.as_millis() < expires_at.as_millis()
}

/// Bounded in-memory pushed authorization request store implementing
/// [`carozo::ParStore`].
///
/// # Security Invariant
///
/// Holds at most [`MAX_PAR_REQUESTS`] entries keyed by one-way
/// [`ParHandleHash`] digests behind its own lock. Every method returns a lazy
/// future that commits atomically inside one lock acquisition. Expired entries
/// at the same handle digest are swept using the explicit `now` supplied to
/// [`ParStore::store_par`], while live duplicates return
/// [`Creation::Duplicate`] without overwriting. A call to
/// [`ParStore::consume_par`] naming a different client never consumes another
/// client's live entry.
pub struct MemoryParStore {
    requests: Mutex<HashMap<ParHandleHash, StoredParRequest>>,
}

impl MemoryParStore {
    /// Creates an empty pushed authorization request store.
    #[must_use]
    pub fn new() -> MemoryParStore {
        MemoryParStore {
            requests: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the number of pushed authorization requests currently held.
    ///
    /// # Security Invariant
    ///
    /// Reports only a count and exposes no request material.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Reports whether the store holds zero pushed authorization requests.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<ParHandleHash, StoredParRequest>> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for MemoryParStore {
    fn default() -> MemoryParStore {
        MemoryParStore::new()
    }
}

impl ParStore for MemoryParStore {
    fn store_par(
        &self,
        handle: ParHandleHash,
        request: PushedAuthorization,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut requests = self.lock();
            if requests
                .get(&handle)
                .is_some_and(|entry| !is_live(now, entry.expires_at))
            {
                requests.remove(&handle);
            }

            if requests.contains_key(&handle) {
                Ok(Creation::Duplicate)
            } else {
                if requests.len() >= MAX_PAR_REQUESTS {
                    requests.retain(|_, entry| is_live(now, entry.expires_at));
                }
                if requests.len() >= MAX_PAR_REQUESTS {
                    Err(Unavailable::new(PAR_CAPABILITY))
                } else {
                    requests.insert(
                        handle,
                        StoredParRequest {
                            request,
                            expires_at,
                        },
                    );
                    Ok(Creation::Created)
                }
            }
        })
    }

    fn consume_par(
        &self,
        handle: ParHandleHash,
        client: ClientIdentifier,
        now: Timestamp,
    ) -> PortFuture<'_, ParLookup> {
        Box::pin(async move {
            let mut requests = self.lock();
            let Some(entry) = requests.get(&handle) else {
                return Ok(ParLookup::Unknown);
            };
            if !is_live(now, entry.expires_at) {
                requests.remove(&handle);
                return Ok(ParLookup::Unknown);
            }
            if entry.request.client() != &client {
                return Ok(ParLookup::Unknown);
            }
            match requests.remove(&handle) {
                Some(entry) => Ok(ParLookup::Found(Box::new(entry.request))),
                None => Ok(ParLookup::Unknown),
            }
        })
    }
}
