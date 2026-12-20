//! In-memory implementations of [`carozo::PrincipalLookup`],
//! [`carozo::CredentialStore`], [`carozo::TotpStore`],
//! [`carozo::PasskeyStore`], and [`carozo::PrincipalAdmin`].
//!
//! The principal and the credential remain separate maps inside the directory
//! state so identity reads never touch credential verifier buffers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use carozo::{
    Creation, CredentialStore, CredentialVerifier, Deletion, MAX_LIST_LIMIT, PasskeyCredential,
    PasskeyCredentialId, PasskeyStore, PortFuture, Principal, PrincipalAdmin, PrincipalId,
    PrincipalLookup, PrincipalName, PrincipalPutOutcome, RecoveryCodeHash, RecoveryCodeOutcome,
    SignCountOutcome, Timestamp, TotpFactor, TotpFactorSummary, TotpStepOutcome, TotpStore,
    TotpStoreOutcome, Unavailable,
};

use super::RegistrationError;

/// Maximum number of principals held in memory by [`MemoryPrincipalDirectory`].
pub const MAX_PRINCIPALS: usize = 16_384;

/// Maximum number of passkey credentials held in memory by
/// [`MemoryPrincipalDirectory`].
pub const MAX_PASSKEYS: usize = 65_536;

/// Maximum number of passkey credentials enrolled for one principal.
pub const MAX_PASSKEYS_PER_PRINCIPAL: usize = 32;

/// Capability name reported when the administrative principal store fails.
const ADMIN_CAPABILITY: &str = "principal_admin";

/// Capability name reported when the passkey store fails.
const PASSKEY_CAPABILITY: &str = "passkey_store";

/// Internal synchronized maps for principals, login names, credential
/// verifiers, TOTP factors, hashed recovery codes, and passkeys.
struct State {
    /// Principals ordered ascending by identifier.
    principals: BTreeMap<PrincipalId, Principal>,
    /// Lookup index from submitted sign-in name to principal identifier.
    names: HashMap<PrincipalName, PrincipalId>,
    /// Credential verifiers keyed by principal identifier.
    verifiers: HashMap<PrincipalId, CredentialVerifier>,
    /// Enrolled RFC 6238 TOTP factors keyed by principal identifier.
    totp: HashMap<PrincipalId, TotpFactor>,
    /// Active single-use recovery code digests keyed by principal identifier.
    recovery_codes: HashMap<PrincipalId, HashSet<RecoveryCodeHash>>,
    /// Enrolled WebAuthn passkeys keyed by credential identifier.
    passkeys: HashMap<PasskeyCredentialId, PasskeyCredential>,
    /// Secondary index from principal identifier to owned passkey credential
    /// identifiers, keeping `list_passkeys` and `delete` proportional to one
    /// principal's enrolled passkeys rather than [`MAX_PASSKEYS`].
    passkeys_by_principal: HashMap<PrincipalId, HashSet<PasskeyCredentialId>>,
}

/// A principal directory that holds registered principals, credential
/// verifiers, TOTP factors, recovery-code digests, and passkeys in memory
/// behind a shared read-write lock.
///
/// # Security Invariant
///
/// Identity, credential, and factor maps stay strictly synchronized inside one
/// write lock acquisition so a verifier or factor never outlives its deleted
/// principal. Duplicate identifiers or duplicate sign-in names return
/// [`Creation::Duplicate`] without replacing existing records. Bounded listings
/// never read or return credential verifiers, and [`TotpStore::totp_summary`]
/// reads only the algorithm and remaining recovery-code count without cloning
/// TOTP secret bytes.
pub struct MemoryPrincipalDirectory {
    state: RwLock<State>,
}

impl MemoryPrincipalDirectory {
    /// Creates a directory from startup-configured principals and verifiers.
    ///
    /// # Error Conditions
    ///
    /// Returns [`RegistrationError::DuplicatePrincipal`] when two principals
    /// share one identifier or one sign-in name.
    pub fn new(
        records: impl IntoIterator<Item = (Principal, CredentialVerifier)>,
    ) -> Result<MemoryPrincipalDirectory, RegistrationError> {
        let mut principals = BTreeMap::new();
        let mut names = HashMap::new();
        let mut verifiers = HashMap::new();
        for (principal, verifier) in records {
            if principals.contains_key(principal.id()) || names.contains_key(principal.name()) {
                return Err(RegistrationError::DuplicatePrincipal(
                    principal.id().clone(),
                ));
            }
            names.insert(principal.name().clone(), principal.id().clone());
            verifiers.insert(principal.id().clone(), verifier);
            principals.insert(principal.id().clone(), principal);
        }
        Ok(MemoryPrincipalDirectory {
            state: RwLock::new(State {
                principals,
                names,
                verifiers,
                totp: HashMap::new(),
                recovery_codes: HashMap::new(),
                passkeys: HashMap::new(),
                passkeys_by_principal: HashMap::new(),
            }),
        })
    }

    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl PrincipalLookup for MemoryPrincipalDirectory {
    fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
        Box::pin(async move {
            let state = self.read();
            let found = state
                .names
                .get(&name)
                .and_then(|id| state.principals.get(id))
                .cloned();
            Ok(found)
        })
    }

    fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
        Box::pin(async move { Ok(self.read().principals.get(&id).cloned()) })
    }
}

impl CredentialStore for MemoryPrincipalDirectory {
    fn verifier(&self, principal: PrincipalId) -> PortFuture<'_, Option<CredentialVerifier>> {
        Box::pin(async move { Ok(self.read().verifiers.get(&principal).cloned()) })
    }
}

impl PrincipalAdmin for MemoryPrincipalDirectory {
    fn register(
        &self,
        principal: Principal,
        verifier: CredentialVerifier,
        _now: Timestamp,
    ) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.write();
            if state.principals.contains_key(principal.id())
                || state.names.contains_key(principal.name())
            {
                Ok(Creation::Duplicate)
            } else if state.principals.len() >= MAX_PRINCIPALS {
                Err(Unavailable::new(ADMIN_CAPABILITY))
            } else {
                state
                    .names
                    .insert(principal.name().clone(), principal.id().clone());
                state.verifiers.insert(principal.id().clone(), verifier);
                state.principals.insert(principal.id().clone(), principal);
                Ok(Creation::Created)
            }
        })
    }

    fn put(
        &self,
        principal: Principal,
        verifier: Option<CredentialVerifier>,
        _now: Timestamp,
    ) -> PortFuture<'_, PrincipalPutOutcome> {
        Box::pin(async move {
            let mut state = self.write();
            let id = principal.id().clone();
            let new_name = principal.name().clone();
            if let Some(existing) = state.principals.get(&id) {
                let old_name = existing.name().clone();
                if old_name != new_name
                    && state.names.get(&new_name).is_some_and(|owner| owner != &id)
                {
                    return Ok(PrincipalPutOutcome::NameConflict);
                }
                if old_name != new_name {
                    state.names.remove(&old_name);
                    state.names.insert(new_name, id.clone());
                }
                if let Some(next_verifier) = verifier {
                    state.verifiers.insert(id.clone(), next_verifier);
                }
                state.principals.insert(id, principal);
                // Preserve enrolled TOTP factors, recovery codes, and passkeys untouched.
                Ok(PrincipalPutOutcome::Updated)
            } else {
                let Some(initial_verifier) = verifier else {
                    return Ok(PrincipalPutOutcome::VerifierRequired);
                };
                if state.names.contains_key(&new_name) {
                    return Ok(PrincipalPutOutcome::NameConflict);
                }
                if state.principals.len() >= MAX_PRINCIPALS {
                    return Err(Unavailable::new(ADMIN_CAPABILITY));
                }
                state.names.insert(new_name, id.clone());
                state.verifiers.insert(id.clone(), initial_verifier);
                state.principals.insert(id, principal);
                Ok(PrincipalPutOutcome::Created)
            }
        })
    }

    fn delete(&self, id: PrincipalId) -> PortFuture<'_, Deletion> {
        Box::pin(async move {
            let mut state = self.write();
            if let Some(removed) = state.principals.remove(&id) {
                state.names.remove(removed.name());
                state.verifiers.remove(&id);
                state.totp.remove(&id);
                state.recovery_codes.remove(&id);
                if let Some(cred_ids) = state.passkeys_by_principal.remove(&id) {
                    for cred_id in cred_ids {
                        state.passkeys.remove(&cred_id);
                    }
                }
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }

    fn list(&self, after: Option<PrincipalId>, limit: u16) -> PortFuture<'_, Vec<Principal>> {
        Box::pin(async move {
            let take = usize::from(limit.clamp(1, MAX_LIST_LIMIT));
            let state = self.read();
            let iter: Box<dyn Iterator<Item = &Principal>> = match after {
                Some(cursor) => Box::new(
                    state
                        .principals
                        .range((Bound::Excluded(cursor), Bound::Unbounded))
                        .map(|(_, principal)| principal),
                ),
                None => Box::new(state.principals.values()),
            };
            Ok(iter.take(take).cloned().collect::<Vec<Principal>>())
        })
    }
}

impl TotpStore for MemoryPrincipalDirectory {
    fn set_totp(
        &self,
        principal: PrincipalId,
        factor: TotpFactor,
        recovery_codes: Vec<RecoveryCodeHash>,
    ) -> PortFuture<'_, TotpStoreOutcome> {
        Box::pin(async move {
            let mut state = self.write();
            if !state.principals.contains_key(&principal) {
                Ok(TotpStoreOutcome::PrincipalUnknown)
            } else {
                state.totp.insert(principal.clone(), factor);
                state
                    .recovery_codes
                    .insert(principal, recovery_codes.into_iter().collect());
                Ok(TotpStoreOutcome::Stored)
            }
        })
    }

    fn totp_factor(&self, principal: PrincipalId) -> PortFuture<'_, Option<TotpFactor>> {
        Box::pin(async move { Ok(self.read().totp.get(&principal).cloned()) })
    }

    fn totp_summary(&self, principal: PrincipalId) -> PortFuture<'_, Option<TotpFactorSummary>> {
        Box::pin(async move {
            let state = self.read();
            let Some(factor) = state.totp.get(&principal) else {
                return Ok(None);
            };
            let recovery_codes_remaining = state
                .recovery_codes
                .get(&principal)
                .map_or(0, |set| u32::try_from(set.len()).unwrap_or(u32::MAX));
            Ok(Some(TotpFactorSummary {
                algorithm: factor.algorithm(),
                recovery_codes_remaining,
            }))
        })
    }

    fn consume_totp_step(
        &self,
        principal: PrincipalId,
        step: i64,
    ) -> PortFuture<'_, TotpStepOutcome> {
        Box::pin(async move {
            let mut state = self.write();
            match state.totp.get_mut(&principal) {
                None => Ok(TotpStepOutcome::Unknown),
                Some(factor) => {
                    if factor.last_used_step().is_some_and(|last| step <= last) {
                        Ok(TotpStepOutcome::Replayed)
                    } else {
                        *factor = TotpFactor::new(
                            factor.algorithm(),
                            factor.secret().clone(),
                            Some(step),
                            factor.created_at(),
                        );
                        Ok(TotpStepOutcome::Accepted)
                    }
                }
            }
        })
    }

    fn has_recovery_code(
        &self,
        principal: PrincipalId,
        hash: RecoveryCodeHash,
    ) -> PortFuture<'_, bool> {
        Box::pin(async move {
            Ok(self
                .read()
                .recovery_codes
                .get(&principal)
                .is_some_and(|set| set.contains(&hash)))
        })
    }

    fn consume_recovery_code(
        &self,
        principal: PrincipalId,
        hash: RecoveryCodeHash,
    ) -> PortFuture<'_, RecoveryCodeOutcome> {
        Box::pin(async move {
            let mut state = self.write();
            let removed = state
                .recovery_codes
                .get_mut(&principal)
                .is_some_and(|set| set.remove(&hash));
            if removed {
                Ok(RecoveryCodeOutcome::Consumed)
            } else {
                Ok(RecoveryCodeOutcome::Unknown)
            }
        })
    }

    fn recovery_code_count(&self, principal: PrincipalId) -> PortFuture<'_, u32> {
        Box::pin(async move {
            Ok(self
                .read()
                .recovery_codes
                .get(&principal)
                .map_or(0, |set| u32::try_from(set.len()).unwrap_or(u32::MAX)))
        })
    }

    fn delete_totp(&self, principal: PrincipalId) -> PortFuture<'_, Deletion> {
        Box::pin(async move {
            let mut state = self.write();
            let removed = state.totp.remove(&principal).is_some();
            state.recovery_codes.remove(&principal);
            if removed {
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }
}

impl PasskeyStore for MemoryPrincipalDirectory {
    fn register_passkey(&self, credential: PasskeyCredential) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.write();
            let principal_passkeys = state
                .passkeys_by_principal
                .get(credential.principal_id())
                .map_or(0, HashSet::len);
            if !state.principals.contains_key(credential.principal_id()) {
                Err(Unavailable::new(PASSKEY_CAPABILITY))
            } else if state.passkeys.contains_key(credential.credential_id()) {
                Ok(Creation::Duplicate)
            } else if state.passkeys.len() >= MAX_PASSKEYS
                || principal_passkeys >= MAX_PASSKEYS_PER_PRINCIPAL
            {
                Err(Unavailable::new(PASSKEY_CAPABILITY))
            } else {
                let cred_id = credential.credential_id().clone();
                let principal_id = credential.principal_id().clone();
                state.passkeys.insert(cred_id.clone(), credential);
                state
                    .passkeys_by_principal
                    .entry(principal_id)
                    .or_default()
                    .insert(cred_id);
                Ok(Creation::Created)
            }
        })
    }

    fn find_passkey(
        &self,
        credential_id: PasskeyCredentialId,
    ) -> PortFuture<'_, Option<PasskeyCredential>> {
        Box::pin(async move { Ok(self.read().passkeys.get(&credential_id).cloned()) })
    }

    fn list_passkeys(&self, principal: PrincipalId) -> PortFuture<'_, Vec<PasskeyCredential>> {
        Box::pin(async move {
            let state = self.read();
            let Some(cred_ids) = state.passkeys_by_principal.get(&principal) else {
                return Ok(Vec::new());
            };
            let mut items: Vec<PasskeyCredential> = cred_ids
                .iter()
                .filter_map(|cred_id| state.passkeys.get(cred_id).cloned())
                .collect();
            items.sort_by(|a, b| {
                a.created_at()
                    .as_millis()
                    .cmp(&b.created_at().as_millis())
                    .then_with(|| {
                        a.credential_id()
                            .as_bytes()
                            .cmp(b.credential_id().as_bytes())
                    })
            });
            Ok(items)
        })
    }

    fn update_passkey_sign_count(
        &self,
        credential_id: PasskeyCredentialId,
        new_sign_count: u32,
        used_at: Timestamp,
    ) -> PortFuture<'_, SignCountOutcome> {
        Box::pin(async move {
            let mut state = self.write();
            match state.passkeys.get_mut(&credential_id) {
                None => Ok(SignCountOutcome::Unknown),
                Some(stored) => {
                    let prev = stored.sign_count();
                    let progressed = (prev == 0 && new_sign_count == 0) || new_sign_count > prev;
                    if !progressed {
                        Ok(SignCountOutcome::Cloned)
                    } else if let Some(updated) = PasskeyCredential::new(
                        stored.credential_id().clone(),
                        stored.principal_id().clone(),
                        *stored.public_key(),
                        new_sign_count,
                        stored.created_at(),
                        Some(used_at),
                        stored.label(),
                    ) {
                        *stored = updated;
                        Ok(SignCountOutcome::Updated)
                    } else {
                        Ok(SignCountOutcome::Unknown)
                    }
                }
            }
        })
    }

    fn delete_passkey(
        &self,
        principal: PrincipalId,
        credential_id: PasskeyCredentialId,
    ) -> PortFuture<'_, Deletion> {
        Box::pin(async move {
            let mut state = self.write();
            let owned = state
                .passkeys
                .get(&credential_id)
                .is_some_and(|cred| cred.principal_id() == &principal);
            if owned {
                state.passkeys.remove(&credential_id);
                if let Some(ids) = state.passkeys_by_principal.get_mut(&principal) {
                    ids.remove(&credential_id);
                    if ids.is_empty() {
                        state.passkeys_by_principal.remove(&principal);
                    }
                }
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use carozo::PasskeyPublicKey;

    use super::*;

    const FIXTURE_VERIFIER: &str = "$argon2id$v=19$m=19456,t=2,p=1$2OVFSwAmGsehKanKntqReQ$VCHj2EumyBefSHJ3xJvwYrVNCmmqMUv/A+wt9DI0kAA";

    fn sample_principal(id: &str) -> (Principal, CredentialVerifier) {
        (
            Principal::new(
                PrincipalId::parse(id).expect("valid id"),
                PrincipalName::parse(id).expect("valid name"),
            ),
            CredentialVerifier::parse(FIXTURE_VERIFIER).expect("valid verifier"),
        )
    }

    fn sample_passkey(
        cred_bytes: &[u8],
        principal_id: &str,
        created_at_ms: i64,
    ) -> PasskeyCredential {
        let key = carozo_crypto::Ed25519SigningKey::from_seed([0x2a; 32]);
        let public = PasskeyPublicKey::ed25519(key.public_key().as_bytes()).expect("valid key");
        PasskeyCredential::new(
            PasskeyCredentialId::from_bytes(cred_bytes.to_vec()).expect("valid cred id"),
            PrincipalId::parse(principal_id).expect("valid principal id"),
            public,
            0,
            Timestamp::from_millis(created_at_ms),
            None,
            "key",
        )
        .expect("valid passkey")
    }

    #[tokio::test]
    async fn passkey_secondary_index_stays_synchronized_across_lifecycle() {
        let dir =
            MemoryPrincipalDirectory::new([sample_principal("alice"), sample_principal("bob")])
                .expect("distinct principals");

        let alice = PrincipalId::parse("alice").expect("valid id");
        let bob = PrincipalId::parse("bob").expect("valid id");
        let a1 = sample_passkey(b"alice-cred-1-0000", "alice", 2_000);
        let a2 = sample_passkey(b"alice-cred-2-0000", "alice", 1_000);
        let b1 = sample_passkey(b"bob-cred-1-000000", "bob", 1_500);

        assert_eq!(
            dir.register_passkey(a1.clone()).await.unwrap(),
            Creation::Created
        );
        assert_eq!(
            dir.register_passkey(a2.clone()).await.unwrap(),
            Creation::Created
        );
        assert_eq!(
            dir.register_passkey(a1.clone()).await.unwrap(),
            Creation::Duplicate
        );
        assert_eq!(
            dir.register_passkey(b1.clone()).await.unwrap(),
            Creation::Created
        );

        // Listing uses the secondary index and orders by (created_at, credential_id).
        let alice_list = dir.list_passkeys(alice.clone()).await.unwrap();
        assert_eq!(alice_list.len(), 2);
        assert_eq!(alice_list[0].credential_id(), a2.credential_id());
        assert_eq!(alice_list[1].credential_id(), a1.credential_id());

        // Cross-principal deletion fails closed and keeps both maps intact.
        assert_eq!(
            dir.delete_passkey(bob.clone(), a1.credential_id().clone())
                .await
                .unwrap(),
            Deletion::Unknown
        );
        assert!(
            dir.find_passkey(a1.credential_id().clone())
                .await
                .unwrap()
                .is_some()
        );

        // Deleting one passkey updates both primary map and secondary index.
        assert_eq!(
            dir.delete_passkey(alice.clone(), a1.credential_id().clone())
                .await
                .unwrap(),
            Deletion::Deleted
        );
        assert!(
            dir.find_passkey(a1.credential_id().clone())
                .await
                .unwrap()
                .is_none()
        );
        let alice_after = dir.list_passkeys(alice.clone()).await.unwrap();
        assert_eq!(alice_after.len(), 1);
        assert_eq!(alice_after[0].credential_id(), a2.credential_id());

        // Deleting the principal cascades through the secondary index without affecting bob.
        assert_eq!(dir.delete(alice.clone()).await.unwrap(), Deletion::Deleted);
        assert!(
            dir.find_passkey(a2.credential_id().clone())
                .await
                .unwrap()
                .is_none()
        );
        assert!(dir.list_passkeys(alice).await.unwrap().is_empty());
        assert!(dir.read().passkeys_by_principal.contains_key(&bob));
        let bob_list = dir.list_passkeys(bob.clone()).await.unwrap();
        assert_eq!(bob_list.len(), 1);
        assert_eq!(bob_list[0].credential_id(), b1.credential_id());

        // Deleting bob's last passkey prunes the empty secondary-index bucket.
        assert_eq!(
            dir.delete_passkey(bob.clone(), b1.credential_id().clone())
                .await
                .unwrap(),
            Deletion::Deleted
        );
        assert!(!dir.read().passkeys_by_principal.contains_key(&bob));
        assert!(dir.list_passkeys(bob).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn register_passkey_enforces_per_principal_cap() {
        let dir =
            MemoryPrincipalDirectory::new([sample_principal("alice"), sample_principal("bob")])
                .expect("distinct principals");

        for index in 0..MAX_PASSKEYS_PER_PRINCIPAL {
            let cred_id = format!("alice-passkey-{index:04}");
            let passkey = sample_passkey(cred_id.as_bytes(), "alice", 1_000 + index as i64);
            assert_eq!(dir.register_passkey(passkey).await, Ok(Creation::Created));
        }

        // Duplicate credential id still reports Duplicate at cap.
        let duplicate = sample_passkey(b"alice-passkey-0000", "alice", 2_000);
        assert_eq!(
            dir.register_passkey(duplicate).await,
            Ok(Creation::Duplicate)
        );

        // A 33rd distinct passkey for alice fails closed with Unavailable.
        let overflow = sample_passkey(b"alice-passkey-overflow", "alice", 2_001);
        assert_eq!(
            dir.register_passkey(overflow).await,
            Err(Unavailable::new(PASSKEY_CAPABILITY))
        );

        // Another principal still registers passkeys independently.
        let bob_key = sample_passkey(b"bob-passkey-0000", "bob", 2_002);
        assert_eq!(dir.register_passkey(bob_key).await, Ok(Creation::Created));
    }
}
