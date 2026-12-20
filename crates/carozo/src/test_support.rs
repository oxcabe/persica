//! Shared test helpers and in-memory port stubs for `carozo` unit tests.

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::audience::Audience;
use crate::authorization_details::{AuthorizationDetails, GrantedPermissions};
use crate::client::{Client, ClientId, ClientIdentifier, ClientMetadataUrl, ClientStatus};
use crate::digest::{CodeHash, ParHandleHash, ReplayJtiHash, SessionHash, TokenHash};
use crate::external_key::ExternalKeySet;
use crate::fault::Unavailable;
use crate::federation::{ExternalIssuerUrl, KeyFetchMode, TrustedIssuer, TrustedIssuerId};
use crate::grant::{
    ActorChain, ClientTokenGrant, Grant, GrantId, Issuance, IssuedTokens, NonInteractiveGrantKind,
    Redemption, ReplayJtiKind, ReplayOutcome, RotatedGrant, Rotation, RotationRequest, TokenKind,
    TokenLookup, TokenRecord, TokenSubject,
};
use crate::key::{ClientPublicKeySet, PublicKeySet};
use crate::mfa::{ChallengeId, PendingChallenge};
use crate::mtls::ConfirmationClaim;
use crate::par::{ParLookup, PushedAuthorization};
use crate::policy::{Policy, PolicyLifetimes};
use crate::port::{
    AdmissionRequest, ChallengeStore, CimdRejectionReason, ClientAdmin, ClientLookup,
    ClientMetadataResolution, ClientMetadataResolver, ClientPutOutcome, Creation, Deletion,
    ExternalKeyDirectory, Grants, JwksUpdateOutcome, KeyDirectory, ParStore, ParkedSignInStatus,
    PortFuture, QuotaLimiter, QuotaOutcome, RandomSource, Recognized, ReplayStore, Retrieved,
    Sessions, StatusUpdateOutcome, TrustedIssuerAdmin, TrustedIssuerPutOutcome, TrustedIssuers,
};
use crate::session::{ParkedHandle, ParkedRequest, ParkedStep, Session};
use crate::time::{Lifetime, Timestamp};

/// Polls a future once and returns its output, panicking immediately if the
/// future returns [`Poll::Pending`].
///
/// Pure core unit tests use synchronous in-memory stubs with no async runtime,
/// so a pending poll indicates a broken stub rather than pending IO.
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("pure carozo unit test future returned Poll::Pending"),
    }
}

/// Returns a standard test policy with distinct lifetimes for every category.
pub(crate) const fn default_policy() -> Policy {
    Policy::new(PolicyLifetimes {
        access_token: Lifetime::from_millis(900_000),
        refresh_token: Lifetime::from_millis(86_400_000),
        authorization_code: Lifetime::from_millis(600_000),
        identifier_token: Lifetime::from_millis(300_000),
        parked_request: Lifetime::from_millis(450_000),
        session: Lifetime::from_millis(3_600_000),
    })
}

/// A deterministic [`RandomSource`] that returns distinct values on every call
/// and tracks how many buffers it filled.
#[derive(Default)]
pub(crate) struct SequenceSource {
    next: AtomicUsize,
}

impl SequenceSource {
    /// Returns the number of calls made to this source.
    pub(crate) fn calls(&self) -> usize {
        self.next.load(Ordering::Relaxed)
    }
}

impl RandomSource for SequenceSource {
    fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable> {
        let counter = self.next.fetch_add(1, Ordering::Relaxed);
        dst.fill(0);
        let be = u64::try_from(counter)
            .expect("counter fits in u64")
            .to_be_bytes();
        let copy_len = dst.len().min(be.len());
        dst[..copy_len].copy_from_slice(&be[..copy_len]);
        if dst.len() == 16 {
            dst[15] = 7;
        } else if dst.len() == 32 {
            dst[31] = 8;
        }
        Ok(())
    }
}

/// An in-memory [`KeyDirectory`] stub that serves a fixed key set or fails.
pub(crate) struct FixtureKeys {
    keys: Option<PublicKeySet>,
}

impl FixtureKeys {
    pub(crate) fn published(keys: PublicKeySet) -> FixtureKeys {
        FixtureKeys { keys: Some(keys) }
    }

    pub(crate) fn unavailable() -> FixtureKeys {
        FixtureKeys { keys: None }
    }
}

impl KeyDirectory for FixtureKeys {
    fn keys(&self) -> PortFuture<'_, PublicKeySet> {
        match &self.keys {
            Some(keys) => {
                let keys = keys.clone();
                Box::pin(async move { Ok(keys) })
            }
            None => Box::pin(async { Err(Unavailable::new("key_directory")) }),
        }
    }
}

/// An in-memory [`ClientLookup`] and [`ClientAdmin`] stub with availability
/// toggle and lookup call counter.
pub(crate) struct FixtureClients {
    clients: Mutex<Vec<Client>>,
    available: bool,
    find_calls: AtomicUsize,
}

impl FixtureClients {
    pub(crate) fn new(clients: Vec<Client>) -> FixtureClients {
        FixtureClients {
            clients: Mutex::new(clients),
            available: true,
            find_calls: AtomicUsize::new(0),
        }
    }

    pub(crate) fn unavailable() -> FixtureClients {
        FixtureClients {
            clients: Mutex::new(Vec::new()),
            available: false,
            find_calls: AtomicUsize::new(0),
        }
    }

    pub(crate) fn find_calls(&self) -> usize {
        self.find_calls.load(Ordering::Relaxed)
    }
}

impl ClientLookup for FixtureClients {
    fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>> {
        self.find_calls.fetch_add(1, Ordering::Relaxed);
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_registry")) });
        }
        let found = self
            .clients
            .lock()
            .expect("the fixture lock")
            .iter()
            .find(|client| client.registered_id() == Some(&id))
            .cloned();
        Box::pin(async move { Ok(found) })
    }
}

impl ClientAdmin for FixtureClients {
    fn register(&self, _client: Client, _now: Timestamp) -> PortFuture<'_, Creation> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_registry")) });
        }
        Box::pin(async { Ok(Creation::Duplicate) })
    }

    fn put(&self, client: Client, _now: Timestamp) -> PortFuture<'_, ClientPutOutcome> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_registry")) });
        }
        let mut clients = self.clients.lock().expect("the fixture lock");
        if let Some(existing) = clients.iter_mut().find(|entry| entry.id() == client.id()) {
            *existing = client;
            Box::pin(async { Ok(ClientPutOutcome::Updated) })
        } else {
            clients.push(client);
            Box::pin(async { Ok(ClientPutOutcome::Created) })
        }
    }

    fn delete(&self, id: ClientId) -> PortFuture<'_, Deletion> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_registry")) });
        }
        let mut clients = self.clients.lock().expect("the fixture lock");
        let before = clients.len();
        clients.retain(|client| client.registered_id() != Some(&id));
        let outcome = if clients.len() < before {
            Deletion::Deleted
        } else {
            Deletion::Unknown
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn list(&self, after: Option<ClientId>, limit: u16) -> PortFuture<'_, Vec<Client>> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_registry")) });
        }
        let mut sorted = self.clients.lock().expect("the fixture lock").clone();
        sorted.sort_by(|a, b| a.id().cmp(b.id()));
        let page: Vec<Client> = sorted
            .into_iter()
            .filter(|c| {
                after
                    .as_ref()
                    .is_none_or(|cursor| c.registered_id().is_some_and(|id| id > cursor))
            })
            .take(usize::from(limit))
            .collect();
        Box::pin(async move { Ok(page) })
    }

    fn update_client_jwks(
        &self,
        id: ClientId,
        keys: ClientPublicKeySet,
    ) -> PortFuture<'_, JwksUpdateOutcome> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_registry")) });
        }
        let mut clients = self.clients.lock().expect("the fixture lock");
        let Some(entry) = clients
            .iter_mut()
            .find(|client| client.registered_id() == Some(&id))
        else {
            return Box::pin(async { Ok(JwksUpdateOutcome::Unknown) });
        };
        let Some(updated) = entry.replace_jwks(keys) else {
            return Box::pin(async { Ok(JwksUpdateOutcome::NotPrivateKeyJwt) });
        };
        *entry = updated;
        Box::pin(async { Ok(JwksUpdateOutcome::Updated) })
    }

    fn set_status(
        &self,
        id: ClientId,
        status: ClientStatus,
        _now: Timestamp,
    ) -> PortFuture<'_, StatusUpdateOutcome> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_registry")) });
        }
        let mut clients = self.clients.lock().expect("the fixture lock");
        let Some(entry) = clients
            .iter_mut()
            .find(|client| client.registered_id() == Some(&id))
        else {
            return Box::pin(async { Ok(StatusUpdateOutcome::Unknown) });
        };
        *entry = entry.with_status(status);
        Box::pin(async { Ok(StatusUpdateOutcome::Updated) })
    }
}

/// An in-memory [`ClientMetadataResolver`] stub for pure-core unit tests.
pub(crate) struct FixtureClientMetadata {
    outcomes: Mutex<HashMap<ClientMetadataUrl, ClientMetadataResolution>>,
    default_outcome: ClientMetadataResolution,
    available: bool,
    calls: AtomicUsize,
}

impl FixtureClientMetadata {
    pub(crate) fn disabled() -> FixtureClientMetadata {
        FixtureClientMetadata {
            outcomes: Mutex::new(HashMap::new()),
            default_outcome: ClientMetadataResolution::Rejected(CimdRejectionReason::Disabled),
            available: true,
            calls: AtomicUsize::new(0),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn enabled() -> FixtureClientMetadata {
        FixtureClientMetadata {
            outcomes: Mutex::new(HashMap::new()),
            default_outcome: ClientMetadataResolution::NotFound,
            available: true,
            calls: AtomicUsize::new(0),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn unavailable() -> FixtureClientMetadata {
        FixtureClientMetadata {
            outcomes: Mutex::new(HashMap::new()),
            default_outcome: ClientMetadataResolution::NotFound,
            available: false,
            calls: AtomicUsize::new(0),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn insert(&self, url: ClientMetadataUrl, resolution: ClientMetadataResolution) {
        self.outcomes
            .lock()
            .expect("the fixture lock")
            .insert(url, resolution);
    }

    #[allow(dead_code)]
    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl ClientMetadataResolver for FixtureClientMetadata {
    fn resolve(
        &self,
        url: ClientMetadataUrl,
        _now: Timestamp,
    ) -> PortFuture<'_, ClientMetadataResolution> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("client_metadata")) });
        }
        let outcome = self
            .outcomes
            .lock()
            .expect("the fixture lock")
            .get(&url)
            .cloned()
            .unwrap_or_else(|| self.default_outcome.clone());
        Box::pin(async move { Ok(outcome) })
    }
}

/// Internal state held by [`FixtureSessions`].
#[derive(Default)]
struct SessionStoreState {
    parked: HashMap<ParkedHandle, (ParkedRequest, Timestamp)>,
    sessions: HashMap<SessionHash, Session>,
    challenges: HashMap<ChallengeId, (PendingChallenge, Timestamp)>,
    par_requests: HashMap<ParHandleHash, (PushedAuthorization, Timestamp)>,
}

/// An in-memory [`Sessions`], [`ChallengeStore`], and [`ParStore`] stub
/// enforcing the full atomic port contract.
pub(crate) struct FixtureSessions {
    state: Mutex<SessionStoreState>,
    available: bool,
    duplicate_park: bool,
}

impl FixtureSessions {
    pub(crate) fn new() -> FixtureSessions {
        FixtureSessions {
            state: Mutex::new(SessionStoreState::default()),
            available: true,
            duplicate_park: false,
        }
    }

    pub(crate) fn unavailable() -> FixtureSessions {
        FixtureSessions {
            available: false,
            ..FixtureSessions::new()
        }
    }

    pub(crate) fn duplicate_park() -> FixtureSessions {
        FixtureSessions {
            duplicate_park: true,
            ..FixtureSessions::new()
        }
    }

    pub(crate) fn insert_session(&self, session: Session) {
        self.state
            .lock()
            .expect("the fixture lock")
            .sessions
            .insert(session.hash(), session);
    }

    pub(crate) fn parked_entries(&self) -> Vec<(ParkedHandle, ParkedRequest, Timestamp)> {
        self.state
            .lock()
            .expect("the fixture lock")
            .parked
            .iter()
            .map(|(handle, (request, expires_at))| (handle.clone(), request.clone(), *expires_at))
            .collect()
    }

    pub(crate) fn has_parked(&self, handle: &ParkedHandle) -> bool {
        self.state
            .lock()
            .expect("the fixture lock")
            .parked
            .contains_key(handle)
    }

    pub(crate) fn request(&self, handle: &ParkedHandle) -> Option<ParkedRequest> {
        self.state
            .lock()
            .expect("the fixture lock")
            .parked
            .get(handle)
            .map(|(request, _)| request.clone())
    }

    pub(crate) fn expires_at(&self, handle: &ParkedHandle) -> Option<Timestamp> {
        self.state
            .lock()
            .expect("the fixture lock")
            .parked
            .get(handle)
            .map(|(_, expires_at)| *expires_at)
    }

    pub(crate) fn session(&self, digest: SessionHash) -> Option<Session> {
        self.state
            .lock()
            .expect("the fixture lock")
            .sessions
            .get(&digest)
            .cloned()
    }

    pub(crate) fn session_count(&self) -> usize {
        self.state.lock().expect("the fixture lock").sessions.len()
    }

    pub(crate) fn challenge_count(&self) -> usize {
        self.state
            .lock()
            .expect("the fixture lock")
            .challenges
            .len()
    }
}

impl Sessions for FixtureSessions {
    fn park(
        &self,
        handle: ParkedHandle,
        request: ParkedRequest,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let occupied = state
            .parked
            .get(&handle)
            .is_some_and(|(_, existing_exp)| now.as_millis() < existing_exp.as_millis());
        if self.duplicate_park || occupied {
            return Box::pin(async { Ok(Creation::Duplicate) });
        }
        state.parked.insert(handle, (request, expires_at));
        Box::pin(async { Ok(Creation::Created) })
    }

    fn parked_sign_in_requirements(
        &self,
        handle: ParkedHandle,
        now: Timestamp,
    ) -> PortFuture<'_, ParkedSignInStatus> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let state = self.state.lock().expect("the fixture lock");
        let status = match state.parked.get(&handle) {
            Some((request, expires_at))
                if now.as_millis() < expires_at.as_millis()
                    && matches!(request.step(), ParkedStep::AwaitingSignIn) =>
            {
                ParkedSignInStatus::Awaiting {
                    required_acr: request.required_acr(),
                }
            }
            _ => ParkedSignInStatus::Absent,
        };
        Box::pin(async move { Ok(status) })
    }

    fn parked_consent(
        &self,
        handle: ParkedHandle,
        now: Timestamp,
    ) -> PortFuture<'_, Option<ParkedRequest>> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let state = self.state.lock().expect("the fixture lock");
        let found = match state.parked.get(&handle) {
            Some((request, expires_at))
                if now.as_millis() < expires_at.as_millis()
                    && matches!(request.step(), ParkedStep::AwaitingConsent { .. }) =>
            {
                Some(request.clone())
            }
            _ => None,
        };
        Box::pin(async move { Ok(found) })
    }

    fn lookup(&self, session: SessionHash, now: Timestamp) -> PortFuture<'_, Recognized> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let state = self.state.lock().expect("the fixture lock");
        let outcome = match state.sessions.get(&session) {
            Some(stored) if stored.is_live_at(now) => Recognized::Live(stored.clone()),
            _ => Recognized::Unknown,
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn admit(&self, admission: AdmissionRequest) -> PortFuture<'_, Retrieved> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let Some((request, expires_at)) = state.parked.get(&admission.handle) else {
            return Box::pin(async { Ok(Retrieved::Unknown) });
        };
        if admission.now.as_millis() >= expires_at.as_millis() {
            return Box::pin(async { Ok(Retrieved::Unknown) });
        }
        if !matches!(request.step(), ParkedStep::AwaitingSignIn) {
            return Box::pin(async { Ok(Retrieved::Unknown) });
        }
        if let Some(required_acr) = request.required_acr()
            && admission.auth_strength.acr() < required_acr
        {
            let Some((parked, _)) = state.parked.remove(&admission.handle) else {
                return Box::pin(async { Ok(Retrieved::Unknown) });
            };
            return Box::pin(async move {
                Ok(Retrieved::InsufficientAcr {
                    request: Box::new(parked),
                    required_acr,
                })
            });
        }
        if state.sessions.contains_key(&admission.session)
            || (admission.next_handle != admission.handle
                && state.parked.contains_key(&admission.next_handle))
        {
            return Box::pin(async { Err(Unavailable::new("sessions")) });
        }
        let advanced = request.awaiting_consent(
            admission.principal.clone(),
            crate::session::AuthContext::new(admission.now, admission.auth_strength),
        );
        state.parked.remove(&admission.handle);
        state.sessions.insert(
            admission.session,
            Session::new(
                admission.session,
                admission.principal,
                admission.now,
                admission.session_expires_at,
            )
            .with_auth_strength(admission.auth_strength),
        );
        state.parked.insert(
            admission.next_handle,
            (advanced.clone(), admission.parked_expires_at),
        );
        Box::pin(async move { Ok(Retrieved::Found(advanced)) })
    }

    fn consume(&self, handle: ParkedHandle, now: Timestamp) -> PortFuture<'_, Retrieved> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let Some((request, expires_at)) = state.parked.get(&handle) else {
            return Box::pin(async { Ok(Retrieved::Unknown) });
        };
        if now.as_millis() >= expires_at.as_millis() {
            return Box::pin(async { Ok(Retrieved::Unknown) });
        }
        let request = request.clone();
        state.parked.remove(&handle);
        Box::pin(async move { Ok(Retrieved::Found(request)) })
    }

    fn touch(
        &self,
        session: SessionHash,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Recognized> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let Some(stored) = state.sessions.get(&session) else {
            return Box::pin(async { Ok(Recognized::Unknown) });
        };
        if !stored.is_live_at(now) {
            return Box::pin(async { Ok(Recognized::Unknown) });
        }
        let next_expiry = if expires_at.as_millis() > stored.expires_at().as_millis() {
            expires_at
        } else {
            stored.expires_at()
        };
        let touched = Session::new(
            session,
            stored.principal().clone(),
            stored.issued_at(),
            next_expiry,
        )
        .with_auth_strength(stored.auth_strength());
        state.sessions.insert(session, touched.clone());
        Box::pin(async move { Ok(Recognized::Live(touched)) })
    }

    fn destroy(&self, session: SessionHash, now: Timestamp) -> PortFuture<'_, Recognized> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let outcome = match self
            .state
            .lock()
            .expect("the fixture lock")
            .sessions
            .remove(&session)
        {
            Some(stored) if stored.is_live_at(now) => Recognized::Live(stored),
            _ => Recognized::Unknown,
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn destroy_by_principal(
        &self,
        principal: crate::principal::PrincipalId,
    ) -> PortFuture<'_, u64> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let before = state.sessions.len();
        state
            .sessions
            .retain(|_, session| session.principal() != &principal);
        let removed = u64::try_from(before.saturating_sub(state.sessions.len())).unwrap_or(0);
        Box::pin(async move { Ok(removed) })
    }
}

impl ChallengeStore for FixtureSessions {
    fn store_challenge(
        &self,
        id: ChallengeId,
        challenge: PendingChallenge,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let occupied = state
            .challenges
            .get(&id)
            .is_some_and(|(_, existing_exp)| now.as_millis() < existing_exp.as_millis());
        if occupied {
            return Box::pin(async { Ok(Creation::Duplicate) });
        }
        state.challenges.insert(id, (challenge, expires_at));
        Box::pin(async { Ok(Creation::Created) })
    }

    fn consume_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> PortFuture<'_, Option<PendingChallenge>> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let Some((challenge, expires_at)) = state.challenges.remove(&id) else {
            return Box::pin(async { Ok(None) });
        };
        if now.as_millis() >= expires_at.as_millis() {
            return Box::pin(async { Ok(None) });
        }
        Box::pin(async move { Ok(Some(challenge)) })
    }
}

impl ParStore for FixtureSessions {
    fn store_par(
        &self,
        handle: ParHandleHash,
        request: PushedAuthorization,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let occupied = state
            .par_requests
            .get(&handle)
            .is_some_and(|(_, existing_exp)| now.as_millis() < existing_exp.as_millis());
        if self.duplicate_park || occupied {
            return Box::pin(async { Ok(Creation::Duplicate) });
        }
        state.par_requests.insert(handle, (request, expires_at));
        Box::pin(async { Ok(Creation::Created) })
    }

    fn consume_par(
        &self,
        handle: ParHandleHash,
        client: ClientIdentifier,
        now: Timestamp,
    ) -> PortFuture<'_, ParLookup> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let Some((request, expires_at)) = state.par_requests.get(&handle) else {
            return Box::pin(async { Ok(ParLookup::Unknown) });
        };
        if now.as_millis() >= expires_at.as_millis() {
            state.par_requests.remove(&handle);
            return Box::pin(async { Ok(ParLookup::Unknown) });
        }
        if request.client() != &client {
            return Box::pin(async { Ok(ParLookup::Unknown) });
        }
        let Some((request, _)) = state.par_requests.remove(&handle) else {
            return Box::pin(async { Ok(ParLookup::Unknown) });
        };
        Box::pin(async move { Ok(ParLookup::Found(Box::new(request))) })
    }
}

/// Stored token metadata inside [`FixtureGrants`].
#[derive(Clone)]
struct FixtureToken {
    grant_id: GrantId,
    kind: TokenKind,
    generation: Option<u64>,
    confirmation: Option<ConfirmationClaim>,
    audience: Option<Audience>,
    authorization_details: Option<AuthorizationDetails>,
    issued_at: Timestamp,
    expires_at: Timestamp,
    rotated_at: Option<Timestamp>,
}

/// Stored grant record inside [`FixtureGrants`].
#[derive(Clone)]
struct FixtureGrantEntry {
    grant: Grant,
    consumed: bool,
    revoked: bool,
    tokens_issued: bool,
}

/// Stored non-interactive grant record inside [`FixtureGrants`].
#[derive(Clone)]
struct FixtureClientGrantEntry {
    grant_id: GrantId,
    grant_kind: NonInteractiveGrantKind,
    client: ClientIdentifier,
    subject: TokenSubject,
    permissions: GrantedPermissions,
    audience: Audience,
    actor_chain: Option<ActorChain>,
    revoked: bool,
}

/// Internal state of [`FixtureGrants`].
#[derive(Default)]
struct FixtureGrantsState {
    grants: Vec<FixtureGrantEntry>,
    client_grants: Vec<FixtureClientGrantEntry>,
    tokens: HashMap<TokenHash, FixtureToken>,
    replay_jtis: HashMap<ReplayJtiHash, (ReplayJtiKind, Timestamp)>,
}

/// An in-memory [`Grants`] and [`ReplayStore`] stub enforcing the full atomic
/// port contract with fault injection.
pub(crate) struct FixtureGrants {
    state: Mutex<FixtureGrantsState>,
    creation: Creation,
    available: bool,
}

impl FixtureGrants {
    pub(crate) fn new() -> FixtureGrants {
        FixtureGrants {
            state: Mutex::new(FixtureGrantsState::default()),
            creation: Creation::Created,
            available: true,
        }
    }

    pub(crate) fn duplicate() -> FixtureGrants {
        FixtureGrants {
            creation: Creation::Duplicate,
            ..FixtureGrants::new()
        }
    }

    pub(crate) fn unavailable() -> FixtureGrants {
        FixtureGrants {
            available: false,
            ..FixtureGrants::new()
        }
    }

    pub(crate) fn created(&self) -> Vec<Grant> {
        self.state
            .lock()
            .expect("the fixture lock")
            .grants
            .iter()
            .map(|entry| entry.grant.clone())
            .collect()
    }

    pub(crate) fn only_grant(&self) -> Grant {
        let grants = self.created();
        assert_eq!(grants.len(), 1, "one grant exists");
        grants[0].clone()
    }

    pub(crate) fn token_count(&self) -> usize {
        self.state.lock().expect("the fixture lock").tokens.len()
    }

    pub(crate) fn client_grant_count(&self) -> usize {
        self.state
            .lock()
            .expect("the fixture lock")
            .client_grants
            .len()
    }

    pub(crate) fn tokens_issued(&self, grant_id: &GrantId) -> bool {
        self.state
            .lock()
            .expect("the fixture lock")
            .grants
            .iter()
            .find(|entry| entry.grant.id() == grant_id)
            .is_some_and(|entry| entry.tokens_issued)
    }
}

impl Grants for FixtureGrants {
    fn create(&self, grant: Grant) -> PortFuture<'_, Creation> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let outcome = {
            let mut state = self.state.lock().expect("the fixture lock");
            if self.creation == Creation::Duplicate
                || state
                    .grants
                    .iter()
                    .any(|held| held.grant.code() == grant.code() || held.grant.id() == grant.id())
            {
                Creation::Duplicate
            } else {
                state.grants.push(FixtureGrantEntry {
                    grant,
                    consumed: false,
                    revoked: false,
                    tokens_issued: false,
                });
                Creation::Created
            }
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn redeem(&self, code: CodeHash) -> PortFuture<'_, Redemption> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let outcome = {
            let mut state = self.state.lock().expect("the fixture lock");
            match state
                .grants
                .iter_mut()
                .find(|entry| entry.grant.code() == code)
            {
                None => Redemption::Unknown,
                Some(entry) if entry.revoked => Redemption::Unknown,
                Some(entry) if entry.consumed => Redemption::Consumed(*entry.grant.id()),
                Some(entry) => {
                    entry.consumed = true;
                    Redemption::Open(Box::new(entry.grant.clone()))
                }
            }
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn issue(&self, grant_id: GrantId, tokens: IssuedTokens) -> PortFuture<'_, Issuance> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let outcome = {
            let mut state = self.state.lock().expect("the fixture lock");
            let Some(index) = state
                .grants
                .iter()
                .position(|entry| entry.grant.id() == &grant_id)
            else {
                return Box::pin(async { Ok(Issuance::NotEligible) });
            };
            if !state.grants[index].consumed || state.grants[index].revoked {
                return Box::pin(async { Ok(Issuance::NotEligible) });
            }
            if state.grants[index].tokens_issued || state.tokens.contains_key(&tokens.access()) {
                return Box::pin(async { Ok(Issuance::Duplicate) });
            }
            if let Some(refresh) = tokens.refresh()
                && (refresh.hash() == tokens.access() || state.tokens.contains_key(&refresh.hash()))
            {
                return Box::pin(async { Ok(Issuance::Duplicate) });
            }
            state.grants[index].tokens_issued = true;
            let authz_details = state.grants[index]
                .grant
                .consent()
                .authorization_details()
                .cloned();
            state.tokens.insert(
                tokens.access(),
                FixtureToken {
                    grant_id,
                    kind: TokenKind::Access,
                    generation: None,
                    confirmation: tokens.access_confirmation().cloned(),
                    audience: tokens.access_audience().cloned(),
                    authorization_details: authz_details,
                    issued_at: tokens.issued_at(),
                    expires_at: tokens.access_expires_at(),
                    rotated_at: None,
                },
            );
            if let Some(refresh) = tokens.refresh() {
                state.tokens.insert(
                    refresh.hash(),
                    FixtureToken {
                        grant_id,
                        kind: TokenKind::Refresh,
                        generation: Some(0),
                        confirmation: refresh.confirmation().cloned(),
                        audience: None,
                        authorization_details: None,
                        issued_at: tokens.issued_at(),
                        expires_at: refresh.expires_at(),
                        rotated_at: None,
                    },
                );
            }
            Issuance::Issued
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn rotate(&self, request: RotationRequest) -> PortFuture<'_, Rotation> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let outcome = {
            let mut state = self.state.lock().expect("the fixture lock");
            let Some(token) = state.tokens.get(&request.presented()).cloned() else {
                return Box::pin(async { Ok(Rotation::Unknown) });
            };
            if token.kind != TokenKind::Refresh {
                return Box::pin(async { Ok(Rotation::Unknown) });
            }
            let Some(grant_index) = state
                .grants
                .iter()
                .position(|entry| entry.grant.id() == &token.grant_id)
            else {
                return Box::pin(async { Ok(Rotation::Unknown) });
            };
            if state.grants[grant_index].revoked {
                return Box::pin(async { Ok(Rotation::Unknown) });
            }
            if token.rotated_at.is_some() {
                state.grants[grant_index].revoked = true;
                return Box::pin(async move { Ok(Rotation::Replayed(token.grant_id)) });
            }
            let consent = state.grants[grant_index].grant.consent().clone();
            let (next_generation, effective_details) = match request.evaluate(
                token.grant_id,
                &consent,
                token.expires_at,
                token.generation.unwrap_or(0),
                token.confirmation.as_ref(),
            ) {
                crate::grant::RotationEvaluation::Ready {
                    next_generation,
                    effective_authorization_details,
                } => (next_generation, effective_authorization_details),
                crate::grant::RotationEvaluation::Denied(denial) => {
                    return Box::pin(async move { Ok(denial) });
                }
                crate::grant::RotationEvaluation::GenerationOverflow => {
                    return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
                }
            };
            if state.tokens.contains_key(&request.next_refresh())
                || state.tokens.contains_key(&request.next_access())
            {
                return Box::pin(async { Ok(Rotation::Duplicate) });
            }
            if let Some(existing) = state.tokens.get_mut(&request.presented()) {
                existing.rotated_at = Some(request.now());
            }
            state.tokens.insert(
                request.next_refresh(),
                FixtureToken {
                    grant_id: token.grant_id,
                    kind: TokenKind::Refresh,
                    generation: Some(next_generation),
                    confirmation: token.confirmation.clone(),
                    audience: None,
                    authorization_details: None,
                    issued_at: request.now(),
                    expires_at: token.expires_at,
                    rotated_at: None,
                },
            );
            state.tokens.insert(
                request.next_access(),
                FixtureToken {
                    grant_id: token.grant_id,
                    kind: TokenKind::Access,
                    generation: None,
                    confirmation: request.next_access_confirmation().cloned(),
                    audience: request.requested_audience().cloned(),
                    authorization_details: effective_details,
                    issued_at: request.now(),
                    expires_at: request.access_expires_at(),
                    rotated_at: None,
                },
            );
            let auth = state.grants[grant_index].grant.auth_context();
            Rotation::Rotated(RotatedGrant::new(
                token.grant_id,
                consent,
                next_generation,
                token.expires_at,
                auth,
            ))
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn resolve(&self, token_hash: TokenHash) -> PortFuture<'_, TokenLookup> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let outcome = {
            let state = self.state.lock().expect("the fixture lock");
            let Some(token) = state.tokens.get(&token_hash) else {
                return Box::pin(async { Ok(TokenLookup::Unknown) });
            };
            if let Some(entry) = state
                .grants
                .iter()
                .find(|entry| entry.grant.id() == &token.grant_id)
            {
                if entry.revoked || (token.kind == TokenKind::Refresh && token.rotated_at.is_some())
                {
                    TokenLookup::Inactive {
                        grant_id: token.grant_id,
                        client: entry.grant.consent().client().clone(),
                        kind: token.kind,
                    }
                } else {
                    let base = entry.grant.consent();
                    let permissions = match &token.authorization_details {
                        Some(details) => base
                            .permissions()
                            .clone()
                            .with_authorization_details(details.clone()),
                        None => base.permissions().clone(),
                    };
                    let audience = token
                        .audience
                        .clone()
                        .unwrap_or_else(|| base.audience().clone());
                    let consent = crate::grant::Consent::new(
                        base.client().clone(),
                        base.principal().clone(),
                        permissions,
                        audience,
                    );
                    TokenLookup::Active(
                        TokenRecord::for_principal(
                            token.grant_id,
                            consent,
                            token.kind,
                            token.issued_at,
                            token.expires_at,
                        )
                        .with_confirmation(token.confirmation.clone())
                        .with_auth_context(entry.grant.auth_context()),
                    )
                }
            } else if let Some(entry) = state
                .client_grants
                .iter()
                .find(|entry| entry.grant_id == token.grant_id)
            {
                if entry.revoked {
                    TokenLookup::Inactive {
                        grant_id: token.grant_id,
                        client: entry.client.clone(),
                        kind: token.kind,
                    }
                } else {
                    TokenLookup::Active(
                        TokenRecord::for_non_interactive(
                            token.grant_id,
                            entry.client.clone(),
                            entry.subject.clone(),
                            entry.grant_kind,
                            entry.permissions.clone(),
                            entry.audience.clone(),
                            token.issued_at,
                            token.expires_at,
                        )
                        .with_confirmation(token.confirmation.clone())
                        .with_actor_chain(entry.actor_chain.clone()),
                    )
                }
            } else {
                TokenLookup::Unknown
            }
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn revoke(&self, grant: GrantId) -> PortFuture<'_, ()> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        if let Some(entry) = state
            .grants
            .iter_mut()
            .find(|entry| entry.grant.id() == &grant)
        {
            entry.revoked = true;
        }
        if let Some(entry) = state
            .client_grants
            .iter_mut()
            .find(|entry| entry.grant_id == grant)
        {
            entry.revoked = true;
        }
        Box::pin(async { Ok(()) })
    }

    fn revoke_by_client(&self, client: ClientIdentifier) -> PortFuture<'_, u64> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let mut count = 0u64;
        for entry in &mut state.grants {
            if entry.grant.consent().client() == &client && !entry.revoked {
                entry.revoked = true;
                count += 1;
            }
        }
        for entry in &mut state.client_grants {
            if entry.client == client && !entry.revoked {
                entry.revoked = true;
                count += 1;
            }
        }
        Box::pin(async move { Ok(count) })
    }

    fn revoke_by_principal(&self, principal: crate::principal::PrincipalId) -> PortFuture<'_, u64> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let mut count = 0u64;
        for entry in &mut state.grants {
            if entry.grant.consent().principal() == &principal && !entry.revoked {
                entry.revoked = true;
                count += 1;
            }
        }
        for entry in &mut state.client_grants {
            if matches!(&entry.subject, TokenSubject::Principal(sub) if sub == &principal)
                && !entry.revoked
            {
                entry.revoked = true;
                count += 1;
            }
        }
        Box::pin(async move { Ok(count) })
    }

    fn issue_client_token(&self, grant: ClientTokenGrant) -> PortFuture<'_, Creation> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        let duplicate = self.creation == Creation::Duplicate
            || state.grants.iter().any(|g| g.grant.id() == grant.id())
            || state
                .client_grants
                .iter()
                .any(|g| g.grant_id == *grant.id())
            || state.tokens.contains_key(&grant.access());
        if duplicate {
            return Box::pin(async { Ok(Creation::Duplicate) });
        }
        state.client_grants.push(FixtureClientGrantEntry {
            grant_id: *grant.id(),
            grant_kind: grant.grant_kind(),
            client: grant.client().clone(),
            subject: grant.subject().clone(),
            permissions: grant.permissions().clone(),
            audience: grant.audience().clone(),
            actor_chain: grant.actor_chain().cloned(),
            revoked: false,
        });
        state.tokens.insert(
            grant.access(),
            FixtureToken {
                grant_id: *grant.id(),
                kind: TokenKind::Access,
                generation: None,
                confirmation: grant.confirmation().cloned(),
                audience: Some(grant.audience().clone()),
                authorization_details: grant.authorization_details().cloned(),
                issued_at: grant.issued_at(),
                expires_at: grant.expires_at(),
                rotated_at: None,
            },
        );
        Box::pin(async { Ok(Creation::Created) })
    }
}

/// In-memory [`TrustedIssuers`] and [`TrustedIssuerAdmin`] stub for unit tests.
#[derive(Default)]
pub(crate) struct FixtureTrustedIssuers {
    issuers: Mutex<Vec<TrustedIssuer>>,
    available: bool,
}

impl FixtureTrustedIssuers {
    pub(crate) fn new(issuers: Vec<TrustedIssuer>) -> FixtureTrustedIssuers {
        FixtureTrustedIssuers {
            issuers: Mutex::new(issuers),
            available: true,
        }
    }

    pub(crate) fn empty() -> FixtureTrustedIssuers {
        FixtureTrustedIssuers::new(Vec::new())
    }
}

impl TrustedIssuers for FixtureTrustedIssuers {
    fn find_by_issuer(&self, issuer: ExternalIssuerUrl) -> PortFuture<'_, Option<TrustedIssuer>> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("trusted_issuers")) });
        }
        let found = self
            .issuers
            .lock()
            .expect("the fixture lock")
            .iter()
            .find(|entry| entry.issuer_url() == &issuer)
            .cloned();
        Box::pin(async move { Ok(found) })
    }

    fn find_by_id(&self, id: TrustedIssuerId) -> PortFuture<'_, Option<TrustedIssuer>> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("trusted_issuers")) });
        }
        let found = self
            .issuers
            .lock()
            .expect("the fixture lock")
            .iter()
            .find(|entry| entry.id() == &id)
            .cloned();
        Box::pin(async move { Ok(found) })
    }
}

impl TrustedIssuerAdmin for FixtureTrustedIssuers {
    fn register(&self, issuer: TrustedIssuer, _now: Timestamp) -> PortFuture<'_, Creation> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("trusted_issuers")) });
        }
        let mut guard = self.issuers.lock().expect("the fixture lock");
        if guard
            .iter()
            .any(|e| e.id() == issuer.id() || e.issuer_url() == issuer.issuer_url())
        {
            return Box::pin(async { Ok(Creation::Duplicate) });
        }
        guard.push(issuer);
        Box::pin(async { Ok(Creation::Created) })
    }

    fn put(
        &self,
        issuer: TrustedIssuer,
        _now: Timestamp,
    ) -> PortFuture<'_, TrustedIssuerPutOutcome> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("trusted_issuers")) });
        }
        let mut guard = self.issuers.lock().expect("the fixture lock");
        if guard
            .iter()
            .any(|e| e.id() != issuer.id() && e.issuer_url() == issuer.issuer_url())
        {
            return Box::pin(async { Ok(TrustedIssuerPutOutcome::IssuerUrlConflict) });
        }
        if let Some(existing) = guard.iter_mut().find(|e| e.id() == issuer.id()) {
            *existing = issuer;
            Box::pin(async { Ok(TrustedIssuerPutOutcome::Updated) })
        } else {
            guard.push(issuer);
            Box::pin(async { Ok(TrustedIssuerPutOutcome::Created) })
        }
    }

    fn delete(&self, id: TrustedIssuerId) -> PortFuture<'_, Deletion> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("trusted_issuers")) });
        }
        let mut guard = self.issuers.lock().expect("the fixture lock");
        let before = guard.len();
        guard.retain(|e| e.id() != &id);
        let outcome = if guard.len() < before {
            Deletion::Deleted
        } else {
            Deletion::Unknown
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn list(
        &self,
        after: Option<TrustedIssuerId>,
        limit: u16,
    ) -> PortFuture<'_, Vec<TrustedIssuer>> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("trusted_issuers")) });
        }
        let mut sorted = self.issuers.lock().expect("the fixture lock").clone();
        sorted.sort_by(|a, b| a.id().cmp(b.id()));
        let page: Vec<TrustedIssuer> = sorted
            .into_iter()
            .filter(|e| after.as_ref().is_none_or(|cursor| e.id() > cursor))
            .take(usize::from(limit))
            .collect();
        Box::pin(async move { Ok(page) })
    }
}

/// In-memory [`ExternalKeyDirectory`] stub supporting both cached and refreshed
/// key sets for unit tests.
pub(crate) struct FixtureExternalKeys {
    cached: Mutex<HashMap<TrustedIssuerId, ExternalKeySet>>,
    refreshed: Mutex<HashMap<TrustedIssuerId, ExternalKeySet>>,
    refresh_calls: AtomicUsize,
}

impl FixtureExternalKeys {
    pub(crate) fn empty() -> FixtureExternalKeys {
        FixtureExternalKeys {
            cached: Mutex::new(HashMap::new()),
            refreshed: Mutex::new(HashMap::new()),
            refresh_calls: AtomicUsize::new(0),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn insert_cached(&self, id: TrustedIssuerId, keys: ExternalKeySet) {
        self.cached
            .lock()
            .expect("the fixture lock")
            .insert(id, keys);
    }

    #[allow(dead_code)]
    pub(crate) fn insert_refreshed(&self, id: TrustedIssuerId, keys: ExternalKeySet) {
        self.refreshed
            .lock()
            .expect("the fixture lock")
            .insert(id, keys);
    }

    #[allow(dead_code)]
    pub(crate) fn refresh_calls(&self) -> usize {
        self.refresh_calls.load(Ordering::Relaxed)
    }
}

impl ExternalKeyDirectory for FixtureExternalKeys {
    fn keys_for_issuer(
        &self,
        issuer: TrustedIssuer,
        mode: KeyFetchMode,
        _now: Timestamp,
    ) -> PortFuture<'_, ExternalKeySet> {
        let id = issuer.id().clone();
        if mode == KeyFetchMode::RefreshOnUnknownKey {
            self.refresh_calls.fetch_add(1, Ordering::Relaxed);
            if let Some(keys) = self
                .refreshed
                .lock()
                .expect("the fixture lock")
                .get(&id)
                .cloned()
            {
                return Box::pin(async move { Ok(keys) });
            }
        }
        let found = self
            .cached
            .lock()
            .expect("the fixture lock")
            .get(&id)
            .cloned();
        Box::pin(async move { found.ok_or_else(|| Unavailable::new("external_key_directory")) })
    }
}

/// In-memory [`QuotaLimiter`] stub enforcing fixed 60-second windows per client.
pub(crate) struct FixtureQuotaLimiter {
    windows: Mutex<HashMap<ClientIdentifier, (i64, u32)>>,
    calls: AtomicUsize,
    available: bool,
}

impl FixtureQuotaLimiter {
    pub(crate) fn new() -> FixtureQuotaLimiter {
        FixtureQuotaLimiter {
            windows: Mutex::new(HashMap::new()),
            calls: AtomicUsize::new(0),
            available: true,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl QuotaLimiter for FixtureQuotaLimiter {
    fn check_token_issuance(
        &self,
        client: ClientIdentifier,
        limit_per_minute: u32,
        now: Timestamp,
    ) -> PortFuture<'_, QuotaOutcome> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("quota_limiter")) });
        }
        let mut guard = self.windows.lock().expect("the fixture lock");
        let now_ms = now.as_millis();
        let entry = guard.entry(client).or_insert((now_ms, 0));
        if now_ms.saturating_sub(entry.0) >= 60_000 {
            *entry = (now_ms, 0);
        }
        if entry.1 >= limit_per_minute {
            let elapsed = now_ms.saturating_sub(entry.0);
            let remaining = u64::try_from((60_000 - elapsed).max(1_000)).unwrap_or(1_000);
            return Box::pin(async move {
                Ok(QuotaOutcome::Exceeded {
                    retry_after: Lifetime::from_millis(remaining),
                })
            });
        }
        entry.1 += 1;
        Box::pin(async { Ok(QuotaOutcome::Permitted) })
    }
}

impl ReplayStore for FixtureGrants {
    fn consume_replay_jti(
        &self,
        kind: ReplayJtiKind,
        digest: ReplayJtiHash,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, ReplayOutcome> {
        if !self.available {
            return Box::pin(async { Err(Unavailable::new("a_fixture_store")) });
        }
        let mut state = self.state.lock().expect("the fixture lock");
        if let Some((_, existing_exp)) = state.replay_jtis.get(&digest)
            && existing_exp.as_millis() > now.as_millis()
        {
            return Box::pin(async { Ok(ReplayOutcome::Replayed) });
        }
        state.replay_jtis.insert(digest, (kind, expires_at));
        Box::pin(async { Ok(ReplayOutcome::Accepted) })
    }
}

/// Builds a compact RFC 9449 ES256 DPoP proof JWT for unit tests.
pub(crate) fn sign_es256_dpop_proof(
    key: &carozo_crypto::Es256SigningKey,
    htm: &str,
    htu: &str,
    iat: i64,
    jti: &str,
    nonce: Option<&str>,
    ath: Option<&str>,
) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let (x, y) = key.public_key().coordinates();
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(x),
            "y": URL_SAFE_NO_PAD.encode(y),
        }
    });
    let mut payload = serde_json::Map::new();
    payload.insert(
        String::from("jti"),
        serde_json::Value::String(jti.to_owned()),
    );
    payload.insert(
        String::from("htm"),
        serde_json::Value::String(htm.to_owned()),
    );
    payload.insert(
        String::from("htu"),
        serde_json::Value::String(htu.to_owned()),
    );
    payload.insert(String::from("iat"), serde_json::Value::from(iat));
    if let Some(nonce) = nonce {
        payload.insert(
            String::from("nonce"),
            serde_json::Value::String(nonce.to_owned()),
        );
    }
    if let Some(ath) = ath {
        payload.insert(
            String::from("ath"),
            serde_json::Value::String(ath.to_owned()),
        );
    }
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header json"));
    let payload_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&serde_json::Value::Object(payload)).expect("payload json"));
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = URL_SAFE_NO_PAD.encode(key.sign(signing_input.as_bytes()));
    format!("{signing_input}.{sig}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "pure carozo unit test future returned Poll::Pending")]
    fn block_on_panics_immediately_on_pending_future() {
        let () = block_on(core::future::pending::<()>());
    }
}
