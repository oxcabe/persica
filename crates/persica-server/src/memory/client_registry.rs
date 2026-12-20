//! In-memory implementations of [`carozo::ClientLookup`] and
//! [`carozo::ClientAdmin`].

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use carozo::{
    Client, ClientAdmin, ClientId, ClientLookup, ClientPublicKeySet, ClientPutOutcome,
    ClientStatus, Creation, Deletion, JwksUpdateOutcome, MAX_DISCOVERY_TOKENS, MAX_LIST_LIMIT,
    PortFuture, StatusUpdateOutcome, Timestamp, Unavailable,
};

use super::RegistrationError;

/// Maximum number of clients held in memory by [`MemoryClientRegistry`].
pub const MAX_CLIENTS: usize = 4_096;
const _: () = assert!(MAX_CLIENTS <= crate::discovery::MAX_DISCOVERY_CLIENTS);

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
    state: RwLock<Registry>,
}

/// One lock protects both the client policies and the number of clients that
/// use each scope. An update checks only the old and new policies.
#[derive(Default)]
struct Registry {
    /// Registered clients ordered ascending by identifier.
    clients: BTreeMap<ClientId, Client>,
    scope_counts: BTreeMap<String, usize>,
}

impl Registry {
    /// Preserves the first registration even when the registry is full.
    fn register(&mut self, id: ClientId, client: Client) -> Result<(), RegistrationError> {
        if self.clients.contains_key(&id) {
            return Err(RegistrationError::DuplicateClient(id));
        }
        self.put(id, client)?;
        Ok(())
    }

    /// Validates the resulting registry before changing either map.
    fn put(&mut self, id: ClientId, client: Client) -> Result<ClientPutOutcome, RegistrationError> {
        let previous = self.clients.get(&id);
        if previous.is_none() && self.clients.len() >= MAX_CLIENTS {
            return Err(RegistrationError::TooManyClients);
        }
        let added = client
            .scopes()
            .tokens()
            .filter(|token| !self.scope_counts.contains_key(*token))
            .count();
        let released = previous
            .into_iter()
            .flat_map(|policy| policy.scopes().tokens())
            .filter(|token| self.scope_counts[*token] == 1 && !client.scopes().contains(token))
            .count();
        if self.scope_counts.len() - released + added > MAX_DISCOVERY_TOKENS {
            return Err(RegistrationError::TooManyClientScopes);
        }

        let outcome = if previous.is_some() {
            self.remove(&id);
            ClientPutOutcome::Updated
        } else {
            ClientPutOutcome::Created
        };
        for token in client.scopes().tokens() {
            *self.scope_counts.entry(token.to_owned()).or_default() += 1;
        }
        self.clients.insert(id, client);
        Ok(outcome)
    }

    /// Releases the scope slot only when its final registration disappears.
    fn remove(&mut self, id: &ClientId) -> Deletion {
        let Some(client) = self.clients.remove(id) else {
            return Deletion::Unknown;
        };
        for token in client.scopes().tokens() {
            let count = self.scope_counts.get_mut(token).expect("registered scope");
            *count -= 1;
            if *count == 0 {
                self.scope_counts.remove(token);
            }
        }
        Deletion::Deleted
    }
}

fn capacity_error(error: RegistrationError) -> Unavailable {
    tracing::warn!(%error, "refused client registration");
    Unavailable::new(ADMIN_CAPABILITY)
}

impl MemoryClientRegistry {
    /// Creates a registry from the startup-configured clients.
    ///
    /// # Error Conditions
    ///
    /// Returns [`RegistrationError`] if clients share an identifier or exceed
    /// the client or scope limit.
    pub fn new(
        clients: impl IntoIterator<Item = Client>,
    ) -> Result<MemoryClientRegistry, RegistrationError> {
        let mut state = Registry::default();
        for client in clients {
            let Some(id) = client.registered_id().cloned() else {
                continue;
            };
            state.register(id, client)?;
        }
        Ok(MemoryClientRegistry {
            state: RwLock::new(state),
        })
    }

    fn read(&self) -> RwLockReadGuard<'_, Registry> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Registry> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ClientLookup for MemoryClientRegistry {
    fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>> {
        Box::pin(async move { Ok(self.read().clients.get(&id).cloned()) })
    }
}

impl ClientAdmin for MemoryClientRegistry {
    fn register(&self, client: Client, _now: Timestamp) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let Some(id) = client.registered_id().cloned() else {
                return Err(Unavailable::new(ADMIN_CAPABILITY));
            };
            let result = self.write().register(id, client);
            match result {
                Ok(()) => Ok(Creation::Created),
                Err(RegistrationError::DuplicateClient(_)) => Ok(Creation::Duplicate),
                Err(error) => Err(capacity_error(error)),
            }
        })
    }

    fn put(&self, client: Client, _now: Timestamp) -> PortFuture<'_, ClientPutOutcome> {
        Box::pin(async move {
            let Some(id) = client.registered_id().cloned() else {
                return Err(Unavailable::new(ADMIN_CAPABILITY));
            };
            let result = self.write().put(id, client);
            result.map_err(capacity_error)
        })
    }

    fn update_client_jwks(
        &self,
        id: ClientId,
        keys: ClientPublicKeySet,
    ) -> PortFuture<'_, JwksUpdateOutcome> {
        Box::pin(async move {
            let mut state = self.write();
            match state.clients.get_mut(&id) {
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
            let mut state = self.write();
            match state.clients.get_mut(&id) {
                None => Ok(StatusUpdateOutcome::Unknown),
                Some(existing) => {
                    *existing = existing.with_status(status);
                    Ok(StatusUpdateOutcome::Updated)
                }
            }
        })
    }

    fn delete(&self, id: ClientId) -> PortFuture<'_, Deletion> {
        Box::pin(async move { Ok(self.write().remove(&id)) })
    }

    fn list(&self, after: Option<ClientId>, limit: u16) -> PortFuture<'_, Vec<Client>> {
        Box::pin(async move {
            let take = usize::from(limit.clamp(1, MAX_LIST_LIMIT));
            let map = &self.read().clients;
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

#[cfg(test)]
mod tests {
    use super::*;
    use carozo::{Audience, ClientType, RegisteredRedirects, Scope};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_writes_respect_the_discovery_scope_limit() {
        let registry = MemoryClientRegistry::new([]).expect("empty registry");
        persica_testkit::conformance::client_scope_capacity(
            &registry,
            &registry,
            Timestamp::from_millis(1_700_000_000_000),
        )
        .await;
    }

    #[test]
    fn startup_refuses_client_and_scope_overflow() {
        fn client(index: usize, token: &str) -> Client {
            Client::new(
                ClientId::parse(&format!("client-{index}")).unwrap(),
                RegisteredRedirects::new(ClientType::Web, &["https://example.test/cb"]).unwrap(),
                Scope::parse(token).unwrap(),
                Audience::parse_single("https://api.example.test").unwrap(),
            )
        }

        assert!(matches!(
            MemoryClientRegistry::new((0..=MAX_CLIENTS).map(|i| client(i, "read"))),
            Err(RegistrationError::TooManyClients)
        ));
        assert!(matches!(
            MemoryClientRegistry::new(
                (0..=MAX_DISCOVERY_TOKENS).map(|i| client(i, &format!("scope:{i}")))
            ),
            Err(RegistrationError::TooManyClientScopes)
        ));
    }
}
