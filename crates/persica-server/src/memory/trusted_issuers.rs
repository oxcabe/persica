//! In-memory implementations of [`carozo::TrustedIssuers`] and
//! [`carozo::TrustedIssuerAdmin`].

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use carozo::{
    Creation, Deletion, ExternalIssuerUrl, MAX_LIST_LIMIT, PortFuture, Timestamp, TrustedIssuer,
    TrustedIssuerAdmin, TrustedIssuerId, TrustedIssuerPutOutcome, TrustedIssuers, Unavailable,
};

use super::RegistrationError;

/// Maximum number of external trusted issuer policies held in memory.
pub const MAX_TRUSTED_ISSUERS: usize = 256;

/// Capability name reported when trusted-issuer administration fails.
const ADMIN_CAPABILITY: &str = "trusted_issuer_admin";

/// Indexed in-memory state enforcing uniqueness of both identifier and issuer
/// URL atomically under one read-write lock.
struct State {
    by_id: BTreeMap<TrustedIssuerId, TrustedIssuer>,
    by_url: HashMap<ExternalIssuerUrl, TrustedIssuerId>,
}

/// Bounded in-memory registry for external [`TrustedIssuer`] federation
/// policies.
///
/// # Security Invariant
///
/// Enforces uniqueness of both [`TrustedIssuerId`] and [`ExternalIssuerUrl`]
/// atomically under one lock up to [`MAX_TRUSTED_ISSUERS`]. Replacing an
/// issuer URL removes the superseded URL index inside the same write lock, and
/// every mutating future defers work until polled.
pub struct MemoryTrustedIssuerRegistry {
    state: RwLock<State>,
}

impl MemoryTrustedIssuerRegistry {
    /// Creates a registry from startup-configured trusted issuer policies.
    ///
    /// # Error Conditions
    ///
    /// Returns [`RegistrationError::DuplicateTrustedIssuer`] or
    /// [`RegistrationError::DuplicateTrustedIssuerUrl`] when two policies
    /// share an identifier or external issuer URL.
    pub fn new(
        issuers: impl IntoIterator<Item = TrustedIssuer>,
    ) -> Result<MemoryTrustedIssuerRegistry, RegistrationError> {
        let mut by_id: BTreeMap<TrustedIssuerId, TrustedIssuer> = BTreeMap::new();
        let mut by_url: HashMap<ExternalIssuerUrl, TrustedIssuerId> = HashMap::new();
        for issuer in issuers {
            if by_id.contains_key(issuer.id()) {
                return Err(RegistrationError::DuplicateTrustedIssuer(
                    issuer.id().clone(),
                ));
            }
            if by_url.contains_key(issuer.issuer_url()) {
                return Err(RegistrationError::DuplicateTrustedIssuerUrl(
                    issuer.issuer_url().clone(),
                ));
            }
            by_url.insert(issuer.issuer_url().clone(), issuer.id().clone());
            by_id.insert(issuer.id().clone(), issuer);
        }
        Ok(MemoryTrustedIssuerRegistry {
            state: RwLock::new(State { by_id, by_url }),
        })
    }

    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for MemoryTrustedIssuerRegistry {
    fn default() -> MemoryTrustedIssuerRegistry {
        MemoryTrustedIssuerRegistry {
            state: RwLock::new(State {
                by_id: BTreeMap::new(),
                by_url: HashMap::new(),
            }),
        }
    }
}

impl TrustedIssuers for MemoryTrustedIssuerRegistry {
    fn find_by_issuer(&self, issuer: ExternalIssuerUrl) -> PortFuture<'_, Option<TrustedIssuer>> {
        Box::pin(async move {
            let state = self.read();
            let Some(id) = state.by_url.get(&issuer) else {
                return Ok(None);
            };
            Ok(state.by_id.get(id).cloned())
        })
    }

    fn find_by_id(&self, id: TrustedIssuerId) -> PortFuture<'_, Option<TrustedIssuer>> {
        Box::pin(async move { Ok(self.read().by_id.get(&id).cloned()) })
    }
}

impl TrustedIssuerAdmin for MemoryTrustedIssuerRegistry {
    fn register(&self, issuer: TrustedIssuer, _now: Timestamp) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.write();
            if state.by_id.contains_key(issuer.id())
                || state.by_url.contains_key(issuer.issuer_url())
            {
                return Ok(Creation::Duplicate);
            }
            if state.by_id.len() >= MAX_TRUSTED_ISSUERS {
                return Err(Unavailable::new(ADMIN_CAPABILITY));
            }
            state
                .by_url
                .insert(issuer.issuer_url().clone(), issuer.id().clone());
            state.by_id.insert(issuer.id().clone(), issuer);
            Ok(Creation::Created)
        })
    }

    fn put(
        &self,
        issuer: TrustedIssuer,
        _now: Timestamp,
    ) -> PortFuture<'_, TrustedIssuerPutOutcome> {
        Box::pin(async move {
            let mut state = self.write();
            if let Some(owner) = state.by_url.get(issuer.issuer_url())
                && owner != issuer.id()
            {
                return Ok(TrustedIssuerPutOutcome::IssuerUrlConflict);
            }
            if let Some(previous) = state.by_id.get(issuer.id()) {
                let previous_url = previous.issuer_url().clone();
                if &previous_url != issuer.issuer_url() {
                    state.by_url.remove(&previous_url);
                    state
                        .by_url
                        .insert(issuer.issuer_url().clone(), issuer.id().clone());
                }
                state.by_id.insert(issuer.id().clone(), issuer);
                return Ok(TrustedIssuerPutOutcome::Updated);
            }
            if state.by_id.len() >= MAX_TRUSTED_ISSUERS {
                return Err(Unavailable::new(ADMIN_CAPABILITY));
            }
            state
                .by_url
                .insert(issuer.issuer_url().clone(), issuer.id().clone());
            state.by_id.insert(issuer.id().clone(), issuer);
            Ok(TrustedIssuerPutOutcome::Created)
        })
    }

    fn delete(&self, id: TrustedIssuerId) -> PortFuture<'_, Deletion> {
        Box::pin(async move {
            let mut state = self.write();
            match state.by_id.remove(&id) {
                Some(removed) => {
                    state.by_url.remove(removed.issuer_url());
                    Ok(Deletion::Deleted)
                }
                None => Ok(Deletion::Unknown),
            }
        })
    }

    fn list(
        &self,
        after: Option<TrustedIssuerId>,
        limit: u16,
    ) -> PortFuture<'_, Vec<TrustedIssuer>> {
        Box::pin(async move {
            let take = usize::from(limit.clamp(1, MAX_LIST_LIMIT));
            let state = self.read();
            let iter: Box<dyn Iterator<Item = &TrustedIssuer>> = match after {
                Some(cursor) => Box::new(
                    state
                        .by_id
                        .range((Bound::Excluded(cursor), Bound::Unbounded))
                        .map(|(_, issuer)| issuer),
                ),
                None => Box::new(state.by_id.values()),
            };
            Ok(iter.take(take).cloned().collect::<Vec<TrustedIssuer>>())
        })
    }
}
