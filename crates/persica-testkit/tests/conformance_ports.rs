//! The shared async conformance suite run against the in-memory test doubles
//! held in this crate.
//!
//! Each test runs on a multi-thread Tokio runtime so the exact same async suite
//! validates both in-memory doubles and durable IO-backed adapters.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use carozo::{
    ActorChain, AdmissionRequest, AttemptLimiter, Attempts, Audience, AuthorizationDetails,
    ChallengeId, ChallengeStore, CimdPolicy, CimdRejectionReason, Client, ClientAdmin, ClientId,
    ClientIdentifier, ClientLookup, ClientMetadataResolution, ClientMetadataUrl,
    ClientPublicKeySet, ClientPutOutcome, ClientStatus, ClientTokenGrant, ClientType, CodeHash,
    ConfirmationClaim, Consent, Creation, CredentialStore, CredentialVerifier, Deletion, Grant,
    GrantId, Grants, Issuance, IssuedTokens, JwksUpdateOutcome, Lifetime, MAX_LIST_LIMIT,
    NonInteractiveGrantKind, ParHandleHash, ParLookup, ParStore, ParkedHandle, ParkedRequest,
    ParkedSignInStatus, ParkedStep, PasskeyCredential, PasskeyCredentialId, PasskeyStore,
    PendingChallenge, PortFuture, Principal, PrincipalAdmin, PrincipalId, PrincipalLookup,
    PrincipalName, PrincipalPutOutcome, PushedAuthorization, RandomSource, Recognized,
    RecoveryCodeHash, RecoveryCodeOutcome, Redemption, RegisteredRedirects, ReplayJtiHash,
    ReplayJtiKind, ReplayOutcome, ReplayStore, Retrieved, RotatedGrant, Rotation,
    RotationEvaluation, RotationRequest, Scope, Session, SessionHash, Sessions, SignCountOutcome,
    StatusUpdateOutcome, Timestamp, TokenHash, TokenKind, TokenLookup, TokenRecord, TokenSubject,
    TotpFactor, TotpFactorSummary, TotpStepOutcome, TotpStore, TotpStoreOutcome, Unavailable,
    parse_metadata_document,
};
use carozo_crypto::hash_password;
use persica_testkit::conformance::{self, LazyFuturePorts};
use persica_testkit::memory::{
    MemoryClientMetadataResolver, MemoryCredentialCheck, MemoryQuotaLimiter, MemoryTrustedIssuers,
};

/// The number of failures that the limiter double admits in one window.
const LIMIT: u32 = 5;

/// The span of one window of the limiter double, in milliseconds.
const WINDOW_MILLIS: i64 = 60_000;

/// The span of one window of the limiter double.
const WINDOW: Lifetime = Lifetime::from_millis(60_000);

/// The instant that every test supplies as the present.
const NOW: Timestamp = Timestamp::from_millis(1_704_067_200_000);

/// The password used to exercise `MemoryCredentialCheck`.
const TEST_PASSWORD: &str = "conformance-password-fixture";

/// Fixed 16-byte salt used to mint the test Argon2id verifier.
const TEST_SALT: &[u8] = b"conformance-salt";

/// Returns the client that the registry double holds.
fn client() -> Client {
    let redirects = RegisteredRedirects::new(ClientType::Web, &["https://client.example/callback"])
        .expect("a registered redirect");
    Client::new(
        ClientId::parse("sample-app").expect("a valid identifier"),
        redirects,
        Scope::parse("example:read").expect("a valid scope"),
        Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
    )
}

/// Returns the principal that the directory double holds.
fn principal() -> Principal {
    Principal::new(
        PrincipalId::parse("demo").expect("a valid identifier"),
        PrincipalName::parse("demo").expect("a valid name"),
    )
}

/// Returns the verifier that the directory double holds.
fn verifier() -> CredentialVerifier {
    CredentialVerifier::parse("$argon2id$fixture").expect("a fixture verifier")
}

/// A registry that holds its clients in a map.
struct Registry(Mutex<BTreeMap<ClientId, Client>>);

impl Registry {
    fn new(clients: impl IntoIterator<Item = Client>) -> Registry {
        Registry(Mutex::new(
            clients
                .into_iter()
                .map(|client| {
                    let id = client
                        .registered_id()
                        .expect("registry holds registered clients")
                        .clone();
                    (id, client)
                })
                .collect(),
        ))
    }
}

impl ClientLookup for Registry {
    fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>> {
        Box::pin(async move {
            let found = self
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&id)
                .cloned();
            Ok(found)
        })
    }
}

impl ClientAdmin for Registry {
    fn register(&self, client: Client, _now: Timestamp) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let id = client
                .registered_id()
                .expect("client admin registers static clients")
                .clone();
            let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if let std::collections::btree_map::Entry::Vacant(entry) = map.entry(id) {
                entry.insert(client);
                Ok(Creation::Created)
            } else {
                Ok(Creation::Duplicate)
            }
        })
    }

    fn put(&self, client: Client, _now: Timestamp) -> PortFuture<'_, ClientPutOutcome> {
        Box::pin(async move {
            let id = client
                .registered_id()
                .expect("client admin stores static clients")
                .clone();
            let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = map.get_mut(&id) {
                *existing = client;
                Ok(ClientPutOutcome::Updated)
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
            let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let outcome = match map.get_mut(&id) {
                None => JwksUpdateOutcome::Unknown,
                Some(existing) => match existing.replace_jwks(keys) {
                    Some(updated) => {
                        *existing = updated;
                        JwksUpdateOutcome::Updated
                    }
                    None => JwksUpdateOutcome::NotPrivateKeyJwt,
                },
            };
            Ok(outcome)
        })
    }

    fn set_status(
        &self,
        id: ClientId,
        status: ClientStatus,
        _now: Timestamp,
    ) -> PortFuture<'_, StatusUpdateOutcome> {
        Box::pin(async move {
            let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(existing) = map.get_mut(&id) else {
                return Ok(StatusUpdateOutcome::Unknown);
            };
            *existing = existing.with_status(status);
            Ok(StatusUpdateOutcome::Updated)
        })
    }

    fn delete(&self, id: ClientId) -> PortFuture<'_, Deletion> {
        Box::pin(async move {
            let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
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
            let map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let page = match after {
                Some(cursor) => map
                    .range((Bound::Excluded(cursor), Bound::Unbounded))
                    .map(|(_, client)| client.clone())
                    .take(take)
                    .collect(),
                None => map.values().take(take).cloned().collect(),
            };
            Ok(page)
        })
    }
}

/// Internal maps of the test directory double.
struct DirectoryState {
    principals: BTreeMap<PrincipalId, Principal>,
    names: HashMap<PrincipalName, PrincipalId>,
    verifiers: HashMap<PrincipalId, CredentialVerifier>,
    totp: HashMap<PrincipalId, TotpFactor>,
    recovery_codes: HashMap<PrincipalId, HashSet<RecoveryCodeHash>>,
    passkeys: HashMap<PasskeyCredentialId, PasskeyCredential>,
}

/// A directory that holds principals, verifiers, TOTP factors, and passkeys.
struct Directory(Mutex<DirectoryState>);

impl Directory {
    fn new(records: impl IntoIterator<Item = (Principal, CredentialVerifier)>) -> Directory {
        let mut state = DirectoryState {
            principals: BTreeMap::new(),
            names: HashMap::new(),
            verifiers: HashMap::new(),
            totp: HashMap::new(),
            recovery_codes: HashMap::new(),
            passkeys: HashMap::new(),
        };
        for (principal, verifier) in records {
            state
                .names
                .insert(principal.name().clone(), principal.id().clone());
            state.verifiers.insert(principal.id().clone(), verifier);
            state.principals.insert(principal.id().clone(), principal);
        }
        Directory(Mutex::new(state))
    }

    fn lock(&self) -> MutexGuard<'_, DirectoryState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl PrincipalLookup for Directory {
    fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
        Box::pin(async move {
            let state = self.lock();
            let found = state
                .names
                .get(&name)
                .and_then(|id| state.principals.get(id))
                .cloned();
            Ok(found)
        })
    }

    fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
        Box::pin(async move {
            let found = self.lock().principals.get(&id).cloned();
            Ok(found)
        })
    }
}

impl CredentialStore for Directory {
    fn verifier(&self, principal: PrincipalId) -> PortFuture<'_, Option<CredentialVerifier>> {
        Box::pin(async move {
            let found = self.lock().verifiers.get(&principal).cloned();
            Ok(found)
        })
    }
}

impl TotpStore for Directory {
    fn set_totp(
        &self,
        principal: PrincipalId,
        factor: TotpFactor,
        recovery_codes: Vec<RecoveryCodeHash>,
    ) -> PortFuture<'_, TotpStoreOutcome> {
        Box::pin(async move {
            let mut state = self.lock();
            if !state.principals.contains_key(&principal) {
                return Ok(TotpStoreOutcome::PrincipalUnknown);
            }
            state.totp.insert(principal.clone(), factor);
            state
                .recovery_codes
                .insert(principal, recovery_codes.into_iter().collect());
            Ok(TotpStoreOutcome::Stored)
        })
    }

    fn totp_factor(&self, principal: PrincipalId) -> PortFuture<'_, Option<TotpFactor>> {
        Box::pin(async move { Ok(self.lock().totp.get(&principal).cloned()) })
    }

    fn totp_summary(&self, principal: PrincipalId) -> PortFuture<'_, Option<TotpFactorSummary>> {
        Box::pin(async move {
            let state = self.lock();
            let Some(factor) = state.totp.get(&principal) else {
                return Ok(None);
            };
            let remaining = state
                .recovery_codes
                .get(&principal)
                .map_or(0_u32, |set| u32::try_from(set.len()).unwrap_or(u32::MAX));
            Ok(Some(TotpFactorSummary {
                algorithm: factor.algorithm(),
                recovery_codes_remaining: remaining,
            }))
        })
    }

    fn consume_totp_step(
        &self,
        principal: PrincipalId,
        step: i64,
    ) -> PortFuture<'_, TotpStepOutcome> {
        Box::pin(async move {
            let mut state = self.lock();
            let Some(existing) = state.totp.get(&principal).cloned() else {
                return Ok(TotpStepOutcome::Unknown);
            };
            if existing
                .last_used_step()
                .is_some_and(|previous| step <= previous)
            {
                return Ok(TotpStepOutcome::Replayed);
            }
            let updated = TotpFactor::new(
                existing.algorithm(),
                existing.secret().clone(),
                Some(step),
                existing.created_at(),
            );
            state.totp.insert(principal, updated);
            Ok(TotpStepOutcome::Accepted)
        })
    }

    fn has_recovery_code(
        &self,
        principal: PrincipalId,
        hash: RecoveryCodeHash,
    ) -> PortFuture<'_, bool> {
        Box::pin(async move {
            let present = self
                .lock()
                .recovery_codes
                .get(&principal)
                .is_some_and(|set| set.contains(&hash));
            Ok(present)
        })
    }

    fn consume_recovery_code(
        &self,
        principal: PrincipalId,
        hash: RecoveryCodeHash,
    ) -> PortFuture<'_, RecoveryCodeOutcome> {
        Box::pin(async move {
            let mut state = self.lock();
            let removed = state
                .recovery_codes
                .get_mut(&principal)
                .is_some_and(|set| set.remove(&hash));
            Ok(if removed {
                RecoveryCodeOutcome::Consumed
            } else {
                RecoveryCodeOutcome::Unknown
            })
        })
    }

    fn recovery_code_count(&self, principal: PrincipalId) -> PortFuture<'_, u32> {
        Box::pin(async move {
            let count = self
                .lock()
                .recovery_codes
                .get(&principal)
                .map_or(0_u32, |set| u32::try_from(set.len()).unwrap_or(u32::MAX));
            Ok(count)
        })
    }

    fn delete_totp(&self, principal: PrincipalId) -> PortFuture<'_, Deletion> {
        Box::pin(async move {
            let mut state = self.lock();
            state.recovery_codes.remove(&principal);
            if state.totp.remove(&principal).is_some() {
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }
}

impl PasskeyStore for Directory {
    fn register_passkey(&self, credential: PasskeyCredential) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.lock();
            if state.passkeys.contains_key(credential.credential_id()) {
                Ok(Creation::Duplicate)
            } else {
                state
                    .passkeys
                    .insert(credential.credential_id().clone(), credential);
                Ok(Creation::Created)
            }
        })
    }

    fn find_passkey(
        &self,
        credential_id: PasskeyCredentialId,
    ) -> PortFuture<'_, Option<PasskeyCredential>> {
        Box::pin(async move { Ok(self.lock().passkeys.get(&credential_id).cloned()) })
    }

    fn list_passkeys(&self, principal: PrincipalId) -> PortFuture<'_, Vec<PasskeyCredential>> {
        Box::pin(async move {
            let listed = self
                .lock()
                .passkeys
                .values()
                .filter(|cred| cred.principal_id() == &principal)
                .cloned()
                .collect();
            Ok(listed)
        })
    }

    fn update_passkey_sign_count(
        &self,
        credential_id: PasskeyCredentialId,
        new_sign_count: u32,
        used_at: Timestamp,
    ) -> PortFuture<'_, SignCountOutcome> {
        Box::pin(async move {
            let mut state = self.lock();
            let Some(existing) = state.passkeys.get(&credential_id).cloned() else {
                return Ok(SignCountOutcome::Unknown);
            };
            let allowed = (existing.sign_count() == 0 && new_sign_count == 0)
                || new_sign_count > existing.sign_count();
            if !allowed {
                return Ok(SignCountOutcome::Cloned);
            }
            let updated = PasskeyCredential::new(
                existing.credential_id().clone(),
                existing.principal_id().clone(),
                *existing.public_key(),
                new_sign_count,
                existing.created_at(),
                Some(used_at),
                existing.label(),
            )
            .expect("valid passkey update");
            state.passkeys.insert(credential_id, updated);
            Ok(SignCountOutcome::Updated)
        })
    }

    fn delete_passkey(
        &self,
        principal: PrincipalId,
        credential_id: PasskeyCredentialId,
    ) -> PortFuture<'_, Deletion> {
        Box::pin(async move {
            let mut state = self.lock();
            let owned = state
                .passkeys
                .get(&credential_id)
                .is_some_and(|cred| cred.principal_id() == &principal);
            if owned {
                state.passkeys.remove(&credential_id);
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }
}

impl PrincipalAdmin for Directory {
    fn register(
        &self,
        principal: Principal,
        verifier: CredentialVerifier,
        _now: Timestamp,
    ) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.lock();
            if state.principals.contains_key(principal.id())
                || state.names.contains_key(principal.name())
            {
                Ok(Creation::Duplicate)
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
            let mut state = self.lock();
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
                Ok(PrincipalPutOutcome::Updated)
            } else {
                let Some(initial_verifier) = verifier else {
                    return Ok(PrincipalPutOutcome::VerifierRequired);
                };
                if state.names.contains_key(&new_name) {
                    return Ok(PrincipalPutOutcome::NameConflict);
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
            let mut state = self.lock();
            if let Some(removed) = state.principals.remove(&id) {
                state.names.remove(removed.name());
                state.verifiers.remove(&id);
                state.totp.remove(&id);
                state.recovery_codes.remove(&id);
                state.passkeys.retain(|_, cred| cred.principal_id() != &id);
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }

    fn list(&self, after: Option<PrincipalId>, limit: u16) -> PortFuture<'_, Vec<Principal>> {
        Box::pin(async move {
            let take = usize::from(limit.clamp(1, MAX_LIST_LIMIT));
            let state = self.lock();
            let page = match after {
                Some(cursor) => state
                    .principals
                    .range((Bound::Excluded(cursor), Bound::Unbounded))
                    .map(|(_, principal)| principal.clone())
                    .take(take)
                    .collect(),
                None => state.principals.values().take(take).cloned().collect(),
            };
            Ok(page)
        })
    }
}

/// One parked request and the instant at which it stops being reachable.
struct Parked {
    request: ParkedRequest,
    expires_at: Timestamp,
}

/// One ceremony challenge and the instant at which it stops being reachable.
struct StoredChallenge {
    challenge: PendingChallenge,
    expires_at: Timestamp,
}

/// One pushed authorization request and the instant at which it stops being
/// reachable.
struct StoredPar {
    request: PushedAuthorization,
    expires_at: Timestamp,
}

/// The parked requests, sessions, challenges, and pushed authorization requests
/// of the double.
struct SessionState {
    parked: HashMap<ParkedHandle, Parked>,
    sessions: HashMap<SessionHash, Session>,
    challenges: HashMap<ChallengeId, StoredChallenge>,
    par_requests: HashMap<ParHandleHash, StoredPar>,
}

/// A session store that holds parked requests, sessions, challenges, and PAR
/// entries under one lock.
struct SessionStore(Mutex<SessionState>);

impl SessionStore {
    fn new() -> SessionStore {
        SessionStore(Mutex::new(SessionState {
            parked: HashMap::new(),
            sessions: HashMap::new(),
            challenges: HashMap::new(),
            par_requests: HashMap::new(),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, SessionState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Reports whether an entry expiring at `expires_at` is live at `now`.
const fn is_live(now: Timestamp, expires_at: Timestamp) -> bool {
    now.as_millis() < expires_at.as_millis()
}

impl Sessions for SessionStore {
    fn park(
        &self,
        handle: ParkedHandle,
        request: ParkedRequest,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.lock();
            if state
                .parked
                .get(&handle)
                .is_some_and(|entry| !is_live(now, entry.expires_at))
            {
                state.parked.remove(&handle);
            }
            let outcome = match state.parked.entry(handle) {
                std::collections::hash_map::Entry::Occupied(_) => Creation::Duplicate,
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(Parked {
                        request,
                        expires_at,
                    });
                    Creation::Created
                }
            };
            Ok(outcome)
        })
    }

    fn parked_sign_in_requirements(
        &self,
        handle: ParkedHandle,
        now: Timestamp,
    ) -> PortFuture<'_, ParkedSignInStatus> {
        Box::pin(async move {
            let state = self.lock();
            let status = match state.parked.get(&handle) {
                Some(entry)
                    if is_live(now, entry.expires_at)
                        && entry.request.step() == &ParkedStep::AwaitingSignIn =>
                {
                    ParkedSignInStatus::Awaiting {
                        required_acr: entry.request.required_acr(),
                    }
                }
                _ => ParkedSignInStatus::Absent,
            };
            Ok(status)
        })
    }

    fn parked_consent(
        &self,
        handle: ParkedHandle,
        now: Timestamp,
    ) -> PortFuture<'_, Option<ParkedRequest>> {
        Box::pin(async move {
            let state = self.lock();
            let found = match state.parked.get(&handle) {
                Some(entry)
                    if is_live(now, entry.expires_at)
                        && matches!(entry.request.step(), ParkedStep::AwaitingConsent { .. }) =>
                {
                    Some(entry.request.clone())
                }
                _ => None,
            };
            Ok(found)
        })
    }

    fn lookup(&self, session: SessionHash, now: Timestamp) -> PortFuture<'_, Recognized> {
        Box::pin(async move {
            let state = self.lock();
            match state.sessions.get(&session) {
                Some(record) if is_live(now, record.expires_at()) => {
                    Ok(Recognized::Live(record.clone()))
                }
                _ => Ok(Recognized::Unknown),
            }
        })
    }

    fn admit(&self, request: AdmissionRequest) -> PortFuture<'_, Retrieved> {
        Box::pin(async move {
            let mut state = self.lock();
            let Some(entry) = state.parked.get(&request.handle) else {
                return Ok(Retrieved::Unknown);
            };
            if !is_live(request.now, entry.expires_at) {
                state.parked.remove(&request.handle);
                return Ok(Retrieved::Unknown);
            }
            if entry.request.step() != &ParkedStep::AwaitingSignIn {
                return Ok(Retrieved::Unknown);
            }
            if let Some(required_acr) = entry.request.required_acr()
                && request.auth_strength.acr() < required_acr
            {
                let removed = state
                    .parked
                    .remove(&request.handle)
                    .expect("handle presence was checked under the lock");
                return Ok(Retrieved::InsufficientAcr {
                    request: Box::new(removed.request),
                    required_acr,
                });
            }
            let next_collides = request.next_handle != request.handle
                && state
                    .parked
                    .get(&request.next_handle)
                    .is_some_and(|e| is_live(request.now, e.expires_at));
            let session_collides = state
                .sessions
                .get(&request.session)
                .is_some_and(|s| is_live(request.now, s.expires_at()));
            if session_collides || next_collides {
                Err(Unavailable::new("sessions"))
            } else {
                let removed = state
                    .parked
                    .remove(&request.handle)
                    .expect("handle presence was checked under the lock");
                let advanced = removed.request.awaiting_consent(
                    request.principal.clone(),
                    carozo::AuthContext::new(request.now, request.auth_strength),
                );
                state.sessions.insert(
                    request.session,
                    Session::new(
                        request.session,
                        request.principal,
                        request.now,
                        request.session_expires_at,
                    )
                    .with_auth_strength(request.auth_strength),
                );
                state.parked.insert(
                    request.next_handle,
                    Parked {
                        request: advanced.clone(),
                        expires_at: request.parked_expires_at,
                    },
                );
                Ok(Retrieved::Found(advanced))
            }
        })
    }

    fn consume(&self, handle: ParkedHandle, now: Timestamp) -> PortFuture<'_, Retrieved> {
        Box::pin(async move {
            let mut state = self.lock();
            let live = state
                .parked
                .get(&handle)
                .is_some_and(|entry| is_live(now, entry.expires_at));
            match state.parked.remove(&handle) {
                Some(entry) if live => Ok(Retrieved::Found(entry.request)),
                Some(_) | None => Ok(Retrieved::Unknown),
            }
        })
    }

    fn touch(
        &self,
        session: SessionHash,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Recognized> {
        Box::pin(async move {
            let mut state = self.lock();
            match state.sessions.get(&session).cloned() {
                Some(record) if is_live(now, record.expires_at()) => {
                    let extended = if expires_at.as_millis() > record.expires_at().as_millis() {
                        expires_at
                    } else {
                        record.expires_at()
                    };
                    let updated = Session::new(
                        session,
                        record.principal().clone(),
                        record.issued_at(),
                        extended,
                    )
                    .with_auth_strength(record.auth_strength());
                    state.sessions.insert(session, updated.clone());
                    Ok(Recognized::Live(updated))
                }
                Some(_) => {
                    state.sessions.remove(&session);
                    Ok(Recognized::Unknown)
                }
                None => Ok(Recognized::Unknown),
            }
        })
    }

    fn destroy(&self, session: SessionHash, now: Timestamp) -> PortFuture<'_, Recognized> {
        Box::pin(async move {
            let mut state = self.lock();
            match state.sessions.remove(&session) {
                Some(record) if is_live(now, record.expires_at()) => Ok(Recognized::Live(record)),
                Some(_) | None => Ok(Recognized::Unknown),
            }
        })
    }

    fn destroy_by_principal(&self, principal: PrincipalId) -> PortFuture<'_, u64> {
        Box::pin(async move {
            let mut state = self.lock();
            let before = state.sessions.len();
            state
                .sessions
                .retain(|_, session| session.principal() != &principal);
            Ok(u64::try_from(before.saturating_sub(state.sessions.len())).unwrap_or(0))
        })
    }
}

impl ChallengeStore for SessionStore {
    fn store_challenge(
        &self,
        id: ChallengeId,
        challenge: PendingChallenge,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.lock();
            if state
                .challenges
                .get(&id)
                .is_some_and(|entry| !is_live(now, entry.expires_at))
            {
                state.challenges.remove(&id);
            }
            let outcome = match state.challenges.entry(id) {
                std::collections::hash_map::Entry::Occupied(_) => Creation::Duplicate,
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(StoredChallenge {
                        challenge,
                        expires_at,
                    });
                    Creation::Created
                }
            };
            Ok(outcome)
        })
    }

    fn consume_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> PortFuture<'_, Option<PendingChallenge>> {
        Box::pin(async move {
            let mut state = self.lock();
            let live = state
                .challenges
                .get(&id)
                .is_some_and(|entry| is_live(now, entry.expires_at));
            match state.challenges.remove(&id) {
                Some(entry) if live => Ok(Some(entry.challenge)),
                Some(_) | None => Ok(None),
            }
        })
    }
}

impl ParStore for SessionStore {
    fn store_par(
        &self,
        handle: ParHandleHash,
        request: PushedAuthorization,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.lock();
            if state
                .par_requests
                .get(&handle)
                .is_some_and(|entry| !is_live(now, entry.expires_at))
            {
                state.par_requests.remove(&handle);
            }
            let outcome = match state.par_requests.entry(handle) {
                std::collections::hash_map::Entry::Occupied(_) => Creation::Duplicate,
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(StoredPar {
                        request,
                        expires_at,
                    });
                    Creation::Created
                }
            };
            Ok(outcome)
        })
    }

    fn consume_par(
        &self,
        handle: ParHandleHash,
        client: ClientIdentifier,
        now: Timestamp,
    ) -> PortFuture<'_, ParLookup> {
        Box::pin(async move {
            let mut state = self.lock();
            let Some(entry) = state.par_requests.get(&handle) else {
                return Ok(ParLookup::Unknown);
            };
            let outcome = if !is_live(now, entry.expires_at) {
                state.par_requests.remove(&handle);
                ParLookup::Unknown
            } else if entry.request.client() != &client {
                ParLookup::Unknown
            } else {
                match state.par_requests.remove(&handle) {
                    Some(removed) => ParLookup::Found(Box::new(removed.request)),
                    None => ParLookup::Unknown,
                }
            };
            Ok(outcome)
        })
    }
}

/// One window of the attempt limiter double.
struct Window {
    start: Timestamp,
    failures: u32,
}

/// An attempt limiter that counts failures in one map.
struct Limiter(Mutex<HashMap<PrincipalName, Window>>);

impl Limiter {
    fn new() -> Limiter {
        Limiter(Mutex::new(HashMap::new()))
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<PrincipalName, Window>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl AttemptLimiter for Limiter {
    fn attempt(&self, name: PrincipalName, now: Timestamp) -> PortFuture<'_, Attempts> {
        Box::pin(async move {
            let mut windows = self.lock();
            let window = windows.entry(name).or_insert(Window {
                start: now,
                failures: 0,
            });
            let expires = window.start.as_millis().saturating_add(WINDOW_MILLIS);
            if now.as_millis() >= expires {
                window.start = now;
                window.failures = 0;
            }
            if window.failures >= LIMIT {
                Ok(Attempts::Exhausted {
                    until: Timestamp::from_millis(
                        window.start.as_millis().saturating_add(WINDOW_MILLIS),
                    ),
                })
            } else {
                window.failures += 1;
                Ok(Attempts::Permitted)
            }
        })
    }

    fn clear(&self, name: PrincipalName) -> PortFuture<'_, ()> {
        Box::pin(async move {
            let mut windows = self.lock();
            windows.remove(&name);
            Ok(())
        })
    }
}

/// The condition of one stored grant.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Condition {
    Open,
    Consumed,
    Revoked,
}

/// One stored token entry in the test double.
#[derive(Clone)]
struct StoredToken {
    grant_id: GrantId,
    kind: TokenKind,
    generation: Option<u64>,
    issued_at: Timestamp,
    expires_at: Timestamp,
    rotated_at: Option<Timestamp>,
    audience: Option<Audience>,
    authorization_details: Option<AuthorizationDetails>,
    confirmation: Option<ConfirmationClaim>,
}

/// One stored grant and its redemption condition.
struct Record {
    grant: Grant,
    condition: Condition,
    tokens_issued: bool,
}

/// One stored non-interactive grant in the test double.
struct ClientGrantRecord {
    client: ClientIdentifier,
    subject: TokenSubject,
    grant_kind: NonInteractiveGrantKind,
    permissions: carozo::GrantedPermissions,
    audience: Audience,
    actor_chain: Option<ActorChain>,
    revoked: bool,
}

/// The grants of the double, indexed by identifier, code digest, token digest,
/// and replay `jti` digest.
struct GrantState {
    grants: HashMap<GrantId, Record>,
    client_grants: HashMap<GrantId, ClientGrantRecord>,
    codes: HashMap<CodeHash, GrantId>,
    tokens: HashMap<TokenHash, StoredToken>,
    replay_jtis: HashMap<ReplayJtiHash, Timestamp>,
}

/// A grant and replay store that holds the aggregate in memory.
struct GrantStore(Mutex<GrantState>);

impl GrantStore {
    fn new() -> GrantStore {
        GrantStore(Mutex::new(GrantState {
            grants: HashMap::new(),
            client_grants: HashMap::new(),
            codes: HashMap::new(),
            tokens: HashMap::new(),
            replay_jtis: HashMap::new(),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, GrantState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Grants for GrantStore {
    fn create(&self, grant: Grant) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.lock();
            if state.codes.contains_key(&grant.code()) || state.grants.contains_key(grant.id()) {
                Ok(Creation::Duplicate)
            } else {
                state.codes.insert(grant.code(), *grant.id());
                state.grants.insert(
                    *grant.id(),
                    Record {
                        grant,
                        condition: Condition::Open,
                        tokens_issued: false,
                    },
                );
                Ok(Creation::Created)
            }
        })
    }

    fn redeem(&self, code: CodeHash) -> PortFuture<'_, Redemption> {
        Box::pin(async move {
            let mut state = self.lock();
            let outcome = match state.codes.get(&code).copied() {
                None => Redemption::Unknown,
                Some(id) => match state.grants.get_mut(&id) {
                    None => Redemption::Unknown,
                    Some(record) => match record.condition {
                        Condition::Open => {
                            record.condition = Condition::Consumed;
                            Redemption::Open(Box::new(record.grant.clone()))
                        }
                        Condition::Consumed => Redemption::Consumed(id),
                        Condition::Revoked => Redemption::Unknown,
                    },
                },
            };
            Ok(outcome)
        })
    }

    fn issue(&self, grant: GrantId, tokens: IssuedTokens) -> PortFuture<'_, Issuance> {
        Box::pin(async move {
            let mut state = self.lock();
            let Some(record) = state.grants.get(&grant) else {
                return Ok(Issuance::NotEligible);
            };
            if record.condition != Condition::Consumed {
                return Ok(Issuance::NotEligible);
            }
            if record.tokens_issued || state.tokens.contains_key(&tokens.access()) {
                return Ok(Issuance::Duplicate);
            }
            if let Some(refresh) = tokens.refresh()
                && (refresh.hash() == tokens.access() || state.tokens.contains_key(&refresh.hash()))
            {
                return Ok(Issuance::Duplicate);
            }
            let grant_details = record.grant.consent().authorization_details().cloned();
            state.tokens.insert(
                tokens.access(),
                StoredToken {
                    grant_id: grant,
                    kind: TokenKind::Access,
                    generation: None,
                    issued_at: tokens.issued_at(),
                    expires_at: tokens.access_expires_at(),
                    rotated_at: None,
                    audience: tokens.access_audience().cloned(),
                    authorization_details: grant_details,
                    confirmation: tokens.access_confirmation().cloned(),
                },
            );
            if let Some(refresh) = tokens.refresh() {
                state.tokens.insert(
                    refresh.hash(),
                    StoredToken {
                        grant_id: grant,
                        kind: TokenKind::Refresh,
                        generation: Some(0),
                        issued_at: tokens.issued_at(),
                        expires_at: refresh.expires_at(),
                        rotated_at: None,
                        audience: None,
                        authorization_details: None,
                        confirmation: refresh.confirmation().cloned(),
                    },
                );
            }
            if let Some(record) = state.grants.get_mut(&grant) {
                record.tokens_issued = true;
            }
            Ok(Issuance::Issued)
        })
    }

    fn rotate(&self, request: RotationRequest) -> PortFuture<'_, Rotation> {
        Box::pin(async move {
            let mut state = self.lock();
            let Some(token) = state.tokens.get(&request.presented()).cloned() else {
                return Ok(Rotation::Unknown);
            };
            if token.kind != TokenKind::Refresh {
                return Ok(Rotation::Unknown);
            }
            let grant_id = token.grant_id;
            let Some(record) = state.grants.get(&grant_id) else {
                return Ok(Rotation::Unknown);
            };
            if record.condition == Condition::Revoked {
                return Ok(Rotation::Unknown);
            }
            if token.rotated_at.is_some() {
                if let Some(record) = state.grants.get_mut(&grant_id) {
                    record.condition = Condition::Revoked;
                }
                return Ok(Rotation::Replayed(grant_id));
            }
            let consent = record.grant.consent().clone();
            let auth = record.grant.auth_context();
            let (next_gen, next_access_details) = match request.evaluate(
                grant_id,
                &consent,
                token.expires_at,
                token.generation.unwrap_or(0),
                token.confirmation.as_ref(),
            ) {
                RotationEvaluation::Ready {
                    next_generation,
                    effective_authorization_details,
                } => (next_generation, effective_authorization_details),
                RotationEvaluation::Denied(denial) => return Ok(denial),
                RotationEvaluation::GenerationOverflow => {
                    return Err(Unavailable::new("grants"));
                }
                _ => return Err(Unavailable::new("grants")),
            };
            if state.tokens.contains_key(&request.next_refresh())
                || state.tokens.contains_key(&request.next_access())
            {
                return Ok(Rotation::Duplicate);
            }
            if let Some(existing) = state.tokens.get_mut(&request.presented()) {
                existing.rotated_at = Some(request.now());
            }
            state.tokens.insert(
                request.next_refresh(),
                StoredToken {
                    grant_id,
                    kind: TokenKind::Refresh,
                    generation: Some(next_gen),
                    issued_at: request.now(),
                    expires_at: token.expires_at,
                    rotated_at: None,
                    audience: None,
                    authorization_details: None,
                    confirmation: token.confirmation.clone(),
                },
            );
            state.tokens.insert(
                request.next_access(),
                StoredToken {
                    grant_id,
                    kind: TokenKind::Access,
                    generation: None,
                    issued_at: request.now(),
                    expires_at: request.access_expires_at(),
                    rotated_at: None,
                    audience: request.requested_audience().cloned(),
                    authorization_details: next_access_details,
                    confirmation: request.next_access_confirmation().cloned(),
                },
            );
            Ok(Rotation::Rotated(RotatedGrant::new(
                grant_id,
                consent,
                next_gen,
                token.expires_at,
                auth,
            )))
        })
    }

    fn resolve(&self, token_hash: TokenHash) -> PortFuture<'_, TokenLookup> {
        Box::pin(async move {
            let state = self.lock();
            let Some(token) = state.tokens.get(&token_hash) else {
                return Ok(TokenLookup::Unknown);
            };
            let outcome = if let Some(record) = state.grants.get(&token.grant_id) {
                if record.condition == Condition::Revoked
                    || (token.kind == TokenKind::Refresh && token.rotated_at.is_some())
                {
                    TokenLookup::Inactive {
                        grant_id: token.grant_id,
                        client: record.grant.consent().client().clone(),
                        kind: token.kind,
                    }
                } else {
                    let consent = if let Some(ref narrowed) = token.audience {
                        Consent::new(
                            record.grant.consent().client().clone(),
                            record.grant.consent().principal().clone(),
                            record.grant.consent().permissions().clone(),
                            narrowed.clone(),
                        )
                    } else {
                        record.grant.consent().clone()
                    };
                    let mut token_record = TokenRecord::for_principal(
                        token.grant_id,
                        consent,
                        token.kind,
                        token.issued_at,
                        token.expires_at,
                    )
                    .with_auth_context(record.grant.auth_context())
                    .with_confirmation(token.confirmation.clone());
                    if let Some(narrowed_details) = token.authorization_details.clone() {
                        let permissions = token_record
                            .permissions()
                            .clone()
                            .with_authorization_details(narrowed_details);
                        token_record = token_record.with_permissions(permissions);
                    }
                    TokenLookup::Active(token_record)
                }
            } else if let Some(client_grant) = state.client_grants.get(&token.grant_id) {
                if client_grant.revoked {
                    TokenLookup::Inactive {
                        grant_id: token.grant_id,
                        client: client_grant.client.clone(),
                        kind: token.kind,
                    }
                } else {
                    TokenLookup::Active(
                        TokenRecord::for_non_interactive(
                            token.grant_id,
                            client_grant.client.clone(),
                            client_grant.subject.clone(),
                            client_grant.grant_kind,
                            client_grant.permissions.clone(),
                            client_grant.audience.clone(),
                            token.issued_at,
                            token.expires_at,
                        )
                        .with_confirmation(token.confirmation.clone())
                        .with_actor_chain(client_grant.actor_chain.clone()),
                    )
                }
            } else {
                TokenLookup::Unknown
            };
            Ok(outcome)
        })
    }

    fn revoke(&self, grant: GrantId) -> PortFuture<'_, ()> {
        Box::pin(async move {
            let mut state = self.lock();
            if let Some(record) = state.grants.get_mut(&grant) {
                record.condition = Condition::Revoked;
            }
            if let Some(client_grant) = state.client_grants.get_mut(&grant) {
                client_grant.revoked = true;
            }
            Ok(())
        })
    }

    fn revoke_by_client(&self, client: ClientIdentifier) -> PortFuture<'_, u64> {
        Box::pin(async move {
            let mut state = self.lock();
            let mut count = 0_u64;
            for record in state.grants.values_mut() {
                if record.grant.consent().client() == &client
                    && record.condition != Condition::Revoked
                {
                    record.condition = Condition::Revoked;
                    count += 1;
                }
            }
            for client_grant in state.client_grants.values_mut() {
                if client_grant.client == client && !client_grant.revoked {
                    client_grant.revoked = true;
                    count += 1;
                }
            }
            Ok(count)
        })
    }

    fn revoke_by_principal(&self, principal: PrincipalId) -> PortFuture<'_, u64> {
        Box::pin(async move {
            let mut state = self.lock();
            let mut count = 0_u64;
            for record in state.grants.values_mut() {
                if record.grant.consent().principal() == &principal
                    && record.condition != Condition::Revoked
                {
                    record.condition = Condition::Revoked;
                    count += 1;
                }
            }
            for client_grant in state.client_grants.values_mut() {
                if matches!(&client_grant.subject, TokenSubject::Principal(sub) if sub == &principal)
                    && !client_grant.revoked
                {
                    client_grant.revoked = true;
                    count += 1;
                }
            }
            Ok(count)
        })
    }

    fn issue_client_token(&self, grant: ClientTokenGrant) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.lock();
            if state.grants.contains_key(grant.id())
                || state.client_grants.contains_key(grant.id())
                || state.tokens.contains_key(&grant.access())
            {
                Ok(Creation::Duplicate)
            } else {
                state.client_grants.insert(
                    *grant.id(),
                    ClientGrantRecord {
                        client: grant.client().clone(),
                        subject: grant.subject().clone(),
                        grant_kind: grant.grant_kind(),
                        permissions: grant.permissions().clone(),
                        audience: grant.audience().clone(),
                        actor_chain: grant.actor_chain().cloned(),
                        revoked: false,
                    },
                );
                state.tokens.insert(
                    grant.access(),
                    StoredToken {
                        grant_id: *grant.id(),
                        kind: TokenKind::Access,
                        generation: None,
                        issued_at: grant.issued_at(),
                        expires_at: grant.expires_at(),
                        rotated_at: None,
                        audience: None,
                        authorization_details: grant.authorization_details().cloned(),
                        confirmation: grant.confirmation().cloned(),
                    },
                );
                Ok(Creation::Created)
            }
        })
    }
}

impl ReplayStore for GrantStore {
    fn consume_replay_jti(
        &self,
        _kind: ReplayJtiKind,
        digest: ReplayJtiHash,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, ReplayOutcome> {
        Box::pin(async move {
            let mut state = self.lock();
            if let Some(existing_exp) = state.replay_jtis.get(&digest)
                && existing_exp.as_millis() > now.as_millis()
            {
                Ok(ReplayOutcome::Replayed)
            } else {
                state.replay_jtis.insert(digest, expires_at);
                Ok(ReplayOutcome::Accepted)
            }
        })
    }
}

/// A deterministic counter-backed synchronous random source for conformance tests.
struct Source(AtomicU64);

impl Source {
    fn new() -> Source {
        Source(AtomicU64::new(0))
    }
}

impl RandomSource for Source {
    fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable> {
        let mut remaining = dst;
        while !remaining.is_empty() {
            let count = self.0.fetch_add(1, Ordering::Relaxed);
            let mixed = count
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(0xbf58_476d_1ce4_e5b9);
            let block = mixed.to_le_bytes();
            let take = remaining.len().min(block.len());
            remaining[..take].copy_from_slice(&block[..take]);
            remaining = &mut remaining[take..];
        }
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clients_ports_satisfy_the_shared_suite() {
    let client = client();
    let registry = Registry::new(vec![client.clone()]);
    conformance::clients(&registry, &registry, &[client], NOW).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn principals_ports_satisfy_the_shared_suite() {
    let principal = principal();
    let verifier = verifier();
    let directory = Directory::new(vec![(principal.clone(), verifier.clone())]);
    conformance::principals(
        &directory,
        &directory,
        &directory,
        &directory,
        &directory,
        &[(principal, verifier)],
        NOW,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_checker_satisfies_the_shared_suite() {
    let phc = hash_password(TEST_PASSWORD.as_bytes(), TEST_SALT)
        .expect("the test Argon2id verifier mints");
    let valid_verifier = CredentialVerifier::parse(&phc).expect("the minted verifier parses");
    let checker = MemoryCredentialCheck::new();
    conformance::credential_check(&checker, valid_verifier, TEST_PASSWORD).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_challenges_and_par_ports_satisfy_the_shared_suites() {
    let source = Source::new();
    let store = SessionStore::new();
    conformance::sessions(&store, &source, NOW).await;
    conformance::challenge_store(&store, NOW).await;
    conformance::par_store(&store, NOW).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attempt_limiter_satisfies_the_shared_suite() {
    let limiter = Limiter::new();
    let name = PrincipalName::parse("demo").expect("a valid name");
    conformance::attempt_limiter(&limiter, name, LIMIT, WINDOW, NOW).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grants_and_replay_ports_satisfy_the_shared_suites() {
    let source = Source::new();
    let store = GrantStore::new();
    conformance::grants(&store, &source).await;
    conformance::replay_store(&store, NOW).await;
}

#[test]
fn a_synchronous_random_source_satisfies_the_shared_suite() {
    let source = Source::new();
    conformance::random_source(&source);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_metadata_resolver_satisfies_the_shared_suite() {
    let resolved_url =
        ClientMetadataUrl::parse("https://agent.conformance.example/oauth/client.json")
            .expect("valid metadata url");
    let not_found_url =
        ClientMetadataUrl::parse("https://missing.conformance.example/oauth/client.json")
            .expect("valid metadata url");
    let rejected_url =
        ClientMetadataUrl::parse("https://rejected.conformance.example/oauth/client.json")
            .expect("valid metadata url");
    let policy = CimdPolicy::new(
        Audience::parse(&["https://api.example.test"]).expect("valid audience"),
        Scope::parse("example:read").expect("valid scope"),
    );
    let document = r#"{
        "client_id": "https://agent.conformance.example/oauth/client.json",
        "redirect_uris": ["https://agent.example/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "example:read"
    }"#;
    let resolved_client = parse_metadata_document(&resolved_url, document.as_bytes(), &policy, NOW)
        .expect("valid CIMD document");
    let resolver = MemoryClientMetadataResolver::new();
    resolver.insert_client(resolved_url.clone(), resolved_client.clone());
    resolver.insert(
        rejected_url.clone(),
        ClientMetadataResolution::Rejected(CimdRejectionReason::ForbiddenSecret),
    );
    conformance::client_metadata_resolver(
        &resolver,
        &resolved_url,
        &resolved_client,
        &not_found_url,
        &rejected_url,
        CimdRejectionReason::ForbiddenSecret,
        NOW,
    )
    .await;
    let calls_before = resolver.resolve_calls();
    conformance::client_metadata_lazy_future(
        &resolver,
        &resolved_url,
        &ClientMetadataResolution::Resolved(Box::new(resolved_client)),
        NOW,
    )
    .await;
    assert_eq!(
        resolver.resolve_calls(),
        calls_before + 1,
        "dropping unpolled futures must not invoke the resolver before the single polled resolve"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lazy_port_futures_defer_side_effects_until_polled() {
    let clients = Registry::new(vec![client()]);
    let principals = Directory::new(vec![(principal(), verifier())]);
    let sessions = SessionStore::new();
    let grants = GrantStore::new();
    let limiter = Limiter::new();
    let trusted_issuers = MemoryTrustedIssuers::new();
    let quota = MemoryQuotaLimiter::new();
    conformance::assert_lazy_future_conformance(
        LazyFuturePorts {
            client_lookup: &clients,
            client_admin: &clients,
            principal_lookup: &principals,
            principal_admin: &principals,
            totp: &principals,
            passkeys: &principals,
            sessions: &sessions,
            challenges: &sessions,
            par: &sessions,
            grants: &grants,
            replay: &grants,
            limiter: &limiter,
            trusted_issuer_lookup: &trusted_issuers,
            trusted_issuer_admin: &trusted_issuers,
            quota: &quota,
        },
        LIMIT,
        NOW,
    )
    .await;
}
