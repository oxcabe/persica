//! In-memory implementations of [`carozo::ClientLookup`] and
//! [`carozo::ClientAdmin`].

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use carozo::{
    Client, ClientAdmin, ClientId, ClientLookup, ClientPublicKeySet, ClientPutOutcome,
    ClientStatus, Creation, Deletion, JwksUpdateOutcome, MAX_LIST_LIMIT, PortFuture,
    StatusUpdateOutcome, Timestamp, Unavailable,
};

use super::RegistrationError;

/// Maximum number of clients held in memory by [`MemoryClientRegistry`].
pub const MAX_CLIENTS: usize = 4_096;

/// Capability name reported when the client administration store cannot accept
/// a write.
const ADMIN_CAPABILITY: &str = "client_admin";

/// A client registry that holds registered clients in memory behind a shared
/// read-write lock.
///
/// # Security Invariant
///
/// The map is keyed by [`ClientId`] and bounded by [`MAX_CLIENTS`]. Duplicate
/// registrations always return [`Creation::Duplicate`] without overwriting an
/// existing client policy. Lookups and bounded keyset-paginated listings clone
/// validated values under a brief read lock and never hold a lock across an
/// await point. Every mutating future defers its work until polled.
pub struct MemoryClientRegistry {
    /// Registered clients ordered ascending by identifier.
    clients: RwLock<BTreeMap<ClientId, Client>>,
}

impl MemoryClientRegistry {
    /// Creates a registry from the startup-configured clients.
    ///
    /// # Error Conditions
    ///
    /// Returns [`RegistrationError::DuplicateClient`] when two clients carry
    /// one identifier.
    pub fn new(
        clients: impl IntoIterator<Item = Client>,
    ) -> Result<MemoryClientRegistry, RegistrationError> {
        let mut map: BTreeMap<ClientId, Client> = BTreeMap::new();
        for client in clients {
            let Some(id) = client.registered_id().cloned() else {
                continue;
            };
            if map.contains_key(&id) {
                return Err(RegistrationError::DuplicateClient(id));
            }
            map.insert(id, client);
        }
        Ok(MemoryClientRegistry {
            clients: RwLock::new(map),
        })
    }

    fn read(&self) -> RwLockReadGuard<'_, BTreeMap<ClientId, Client>> {
        self.clients.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, BTreeMap<ClientId, Client>> {
        self.clients.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ClientLookup for MemoryClientRegistry {
    fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>> {
        Box::pin(async move { Ok(self.read().get(&id).cloned()) })
    }
}

impl ClientAdmin for MemoryClientRegistry {
    fn register(&self, client: Client, _now: Timestamp) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let Some(id) = client.registered_id().cloned() else {
                return Err(Unavailable::new(ADMIN_CAPABILITY));
            };
            let mut map = self.write();
            if map.contains_key(&id) {
                Ok(Creation::Duplicate)
            } else if map.len() >= MAX_CLIENTS {
                Err(Unavailable::new(ADMIN_CAPABILITY))
            } else {
                map.insert(id, client);
                Ok(Creation::Created)
            }
        })
    }

    fn put(&self, client: Client, _now: Timestamp) -> PortFuture<'_, ClientPutOutcome> {
        Box::pin(async move {
            let Some(id) = client.registered_id().cloned() else {
                return Err(Unavailable::new(ADMIN_CAPABILITY));
            };
            let mut map = self.write();
            if let Some(existing) = map.get_mut(&id) {
                *existing = client;
                Ok(ClientPutOutcome::Updated)
            } else if map.len() >= MAX_CLIENTS {
                Err(Unavailable::new(ADMIN_CAPABILITY))
            } else {
                map.insert(id, client);
                Ok(ClientPutOutcome::Created)
            }
        })
    }

    fn update_client_jwks(
        &self,
        id: ClientId,
        keys: ClientPublicKeySet,
    ) -> PortFuture<'_, JwksUpdateOutcome> {
        Box::pin(async move {
            let mut map = self.write();
            match map.get_mut(&id) {
                None => Ok(JwksUpdateOutcome::Unknown),
                Some(existing) => match existing.replace_jwks(keys) {
                    Some(updated) => {
                        *existing = updated;
                        Ok(JwksUpdateOutcome::Updated)
                    }
                    None => Ok(JwksUpdateOutcome::NotPrivateKeyJwt),
                },
            }
        })
    }

    fn set_status(
        &self,
        id: ClientId,
        status: ClientStatus,
        _now: Timestamp,
    ) -> PortFuture<'_, StatusUpdateOutcome> {
        Box::pin(async move {
            let mut map = self.write();
            match map.get_mut(&id) {
                None => Ok(StatusUpdateOutcome::Unknown),
                Some(existing) => {
                    *existing = existing.with_status(status);
                    Ok(StatusUpdateOutcome::Updated)
                }
            }
        })
    }

    fn delete(&self, id: ClientId) -> PortFuture<'_, Deletion> {
        Box::pin(async move {
            let mut map = self.write();
            if map.remove(&id).is_some() {
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }

    fn list(&self, after: Option<ClientId>, limit: u16) -> PortFuture<'_, Vec<Client>> {
        Box::pin(async move {
            let take = usize::from(limit.clamp(1, MAX_LIST_LIMIT));
            let map = self.read();
            let iter: Box<dyn Iterator<Item = &Client>> = match after {
                Some(cursor) => Box::new(
                    map.range((Bound::Excluded(cursor), Bound::Unbounded))
                        .map(|(_, client)| client),
                ),
                None => Box::new(map.values()),
            };
            Ok(iter.take(take).cloned().collect::<Vec<Client>>())
        })
    }
}
