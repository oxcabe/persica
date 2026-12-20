//! In-memory implementation of [`carozo::Sessions`].
//!
//! One capability owns both parked authorization requests and authenticated
//! sessions because [`Sessions::admit`] atomically verifies and consumes a
//! sign-in handle, creates the authenticated session, and parks the
//! consent-step request under a fresh handle.
//!
//! # The Current Instant
//!
//! Every method receives `now` explicitly, so this store reads no host clock
//! and tracks no hidden high-water-mark timestamp. An entry is unreachable
//! once `now` is at or after its expiry.
//!
//! # Capacity Policy
//!
//! Both maps follow a sweep-then-refuse policy. When a map reaches
//! [`MAX_PARKED_REQUESTS`] or [`MAX_SESSIONS`], the store sweeps expired
//! entries against the explicit `now` first and refuses the write with
//! [`Unavailable`] if live entries still fill every slot. Neither map ever
//! evicts a live parked request or a live authenticated session.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use carozo::{
    AdmissionRequest, AuthContext, Creation, ParkedHandle, ParkedRequest, ParkedSignInStatus,
    ParkedStep, PortFuture, PrincipalId, Recognized, Retrieved, Session, SessionHash, Sessions,
    Timestamp, Unavailable,
};

/// The capability name that the store reports when a transition is refused.
const SESSIONS_CAPABILITY: &str = "sessions";

/// The largest number of parked requests that the store holds at one time.
///
/// An unauthenticated browser can park a request by hitting the authorization
/// endpoint, so this cap bounds map memory. When live requests fill every slot
/// after sweeping expired entries, [`Sessions::park`] refuses with
/// [`Unavailable`] instead of evicting active flows.
pub const MAX_PARKED_REQUESTS: usize = 16_384;

/// The largest number of sessions that the store holds at one time.
///
/// A session exists only after a credential matched, so this cap bounds the
/// number of live authenticated sessions. When live sessions fill every slot
/// after sweeping expired entries, [`Sessions::admit`] refuses with
/// [`Unavailable`] without mutating state.
pub const MAX_SESSIONS: usize = 16_384;

/// A parked request and the instant at which it stops being reachable.
struct Parked {
    /// The request that the browser parked.
    request: ParkedRequest,
    /// The instant at which the request stops being reachable.
    expires_at: Timestamp,
}

/// The parked requests and the authenticated sessions.
struct State {
    /// The parked requests, keyed by the handle that a form carries.
    parked: HashMap<ParkedHandle, Parked>,
    /// The sessions, keyed by the digest of the identifier that a cookie carries.
    sessions: HashMap<SessionHash, Session>,
}

/// Reports whether an entry that expires at `expires_at` is live at `now`.
///
/// # Security Invariant
///
/// The comparison is strict, so an entry is unreachable at its expiry instant,
/// matching [`Session::is_live_at`].
const fn is_live(now: Timestamp, expires_at: Timestamp) -> bool {
    now.as_millis() < expires_at.as_millis()
}

/// A bounded session store that holds parked requests and sessions in memory.
///
/// # Security Invariant
///
/// The store holds a digest of a session identifier and never the plaintext
/// identifier, so a stored record cannot be presented as a cookie. Every
/// method returns a lazy future that takes the lock once when polled, commits
/// or leaves all state unchanged inside that lock, and drops the guard before
/// completing. Both maps hold at most [`MAX_PARKED_REQUESTS`] and
/// [`MAX_SESSIONS`] entries, sweep expired entries on capacity pressure using
/// the caller-supplied `now`, and refuse writes when full of live entries
/// rather than evicting active flows or live sessions.
pub struct MemorySessions {
    /// The two maps behind one lock.
    state: Mutex<State>,
}

impl MemorySessions {
    /// Creates an empty store.
    ///
    /// # Security Invariant
    ///
    /// The store holds no request and no session, so it cannot admit a handle
    /// that no [`Sessions::park`] call created.
    #[must_use]
    pub fn new() -> MemorySessions {
        MemorySessions {
            state: Mutex::new(State {
                parked: HashMap::new(),
                sessions: HashMap::new(),
            }),
        }
    }

    /// Takes the lock, recovering from a poisoned lock.
    ///
    /// # Security Invariant
    ///
    /// Every transition updates both maps atomically inside one lock
    /// acquisition, so lock recovery reads a consistent state and never panics.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Removes every parked request that ended at `now`.
    ///
    /// # Security Invariant
    ///
    /// The predicate matches the liveness rule of every transition, so this
    /// sweep never removes a live parked request.
    fn sweep_parked(state: &mut State, now: Timestamp) {
        state
            .parked
            .retain(|_, entry| is_live(now, entry.expires_at));
    }

    /// Removes every session that ended at `now`.
    ///
    /// # Security Invariant
    ///
    /// The predicate matches [`Sessions::touch`], so this sweep never removes
    /// a live authenticated session.
    fn sweep_sessions(state: &mut State, now: Timestamp) {
        state
            .sessions
            .retain(|_, record| is_live(now, record.expires_at()));
    }

    /// Returns the number of parked requests that the store currently holds.
    ///
    /// # Security Invariant
    ///
    /// The value reports a count and never an entry, so a test can assert the
    /// cap and the sweep without reading a stored handle.
    #[must_use]
    pub fn parked_len(&self) -> usize {
        self.lock().parked.len()
    }

    /// Returns the number of sessions that the store currently holds.
    ///
    /// # Security Invariant
    ///
    /// The value reports a count and never an entry, so a test can assert the
    /// cap and the sweep without reading a stored digest.
    #[must_use]
    pub fn session_len(&self) -> usize {
        self.lock().sessions.len()
    }
}

impl Default for MemorySessions {
    /// Creates the empty store that [`MemorySessions::new`] describes.
    fn default() -> MemorySessions {
        MemorySessions::new()
    }
}

impl Sessions for MemorySessions {
    /// Parks an authorization request under a handle at `now`.
    ///
    /// # Security Invariant
    ///
    /// The insert commits inside one lock acquisition. If an entry already
    /// exists at `handle` and has expired at `now`, this method purges that
    /// expired entry before inserting. A live entry at `handle` returns
    /// [`Creation::Duplicate`] without replacing the stored request. When
    /// [`MAX_PARKED_REQUESTS`] entries fill the map, this method sweeps
    /// entries expired at `now` and returns [`Unavailable`] if live requests
    /// still fill every slot.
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

            if state.parked.contains_key(&handle) {
                Ok(Creation::Duplicate)
            } else {
                if state.parked.len() >= MAX_PARKED_REQUESTS {
                    Self::sweep_parked(&mut state, now);
                }
                if state.parked.len() >= MAX_PARKED_REQUESTS {
                    Err(Unavailable::new(SESSIONS_CAPABILITY))
                } else {
                    state.parked.insert(
                        handle,
                        Parked {
                            request,
                            expires_at,
                        },
                    );
                    Ok(Creation::Created)
                }
            }
        })
    }

    /// Reports whether `handle` names a live parked authorization request
    /// awaiting sign-in at `now` and returns its optional minimum [`carozo::Acr`]
    /// requirement without mutating or consuming the entry.
    ///
    /// # Security Invariant
    ///
    /// Runs lazily inside one lock acquisition and inspects the entry without
    /// removing or modifying stored state.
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
                        && matches!(entry.request.step(), ParkedStep::AwaitingSignIn) =>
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

    /// Looks up a live parked authorization request at
    /// [`ParkedStep::AwaitingConsent`] without consuming or mutating it.
    ///
    /// # Security Invariant
    ///
    /// Performs a read-only keyed lookup under a single lock acquisition and
    /// returns `Some` only when `handle` is strictly live at `now` and at
    /// [`ParkedStep::AwaitingConsent`]. Never consumes or mutates state.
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

    /// Resolves a live session at `now` without mutating stored state or
    /// extending its expiry.
    ///
    /// # Security Invariant
    ///
    /// Performs a read-only keyed lookup and never extends expiry or removes
    /// entries.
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

    /// Atomically completes the sign-in transition for a parked request.
    ///
    /// # Security Invariant
    ///
    /// All checks and mutations happen inside one lock acquisition. If
    /// `request.handle` is missing, expired at `request.now`, or not at
    /// [`ParkedStep::AwaitingSignIn`], this method returns
    /// [`Retrieved::Unknown`] without mutating any parked request or session.
    /// If `request.session` collides with a live session,
    /// `request.next_handle` collides with a different live parked request, or
    /// live sessions already fill [`MAX_SESSIONS`], this method returns
    /// [`Unavailable`] without mutating state.
    fn admit(&self, request: AdmissionRequest) -> PortFuture<'_, Retrieved> {
        Box::pin(async move {
            let mut state = self.lock();
            let now = request.now;

            let required_acr = match state.parked.get(&request.handle) {
                Some(entry)
                    if is_live(now, entry.expires_at)
                        && matches!(entry.request.step(), ParkedStep::AwaitingSignIn) =>
                {
                    entry.request.required_acr()
                }
                _ => return Ok(Retrieved::Unknown),
            };
            if let Some(min_acr) = required_acr
                && request.auth_strength.acr() < min_acr
            {
                let Some(entry) = state.parked.remove(&request.handle) else {
                    return Ok(Retrieved::Unknown);
                };
                return Ok(Retrieved::InsufficientAcr {
                    request: Box::new(entry.request),
                    required_acr: min_acr,
                });
            }

            let session_collision = state
                .sessions
                .get(&request.session)
                .is_some_and(|record| is_live(now, record.expires_at()));
            let handle_collision = request.next_handle != request.handle
                && state
                    .parked
                    .get(&request.next_handle)
                    .is_some_and(|entry| is_live(now, entry.expires_at));
            let live_sessions = if state.sessions.len() >= MAX_SESSIONS {
                state
                    .sessions
                    .values()
                    .filter(|record| is_live(now, record.expires_at()))
                    .count()
            } else {
                state.sessions.len()
            };
            if session_collision || handle_collision || live_sessions >= MAX_SESSIONS {
                Err(Unavailable::new(SESSIONS_CAPABILITY))
            } else {
                if state.sessions.len() >= MAX_SESSIONS {
                    Self::sweep_sessions(&mut state, now);
                }
                if state.parked.len() >= MAX_PARKED_REQUESTS {
                    Self::sweep_parked(&mut state, now);
                }
                let Some(entry) = state.parked.remove(&request.handle) else {
                    return Ok(Retrieved::Unknown);
                };
                let advanced = entry.request.awaiting_consent(
                    request.principal.clone(),
                    AuthContext::new(now, request.auth_strength),
                );
                let record = Session::new(
                    request.session,
                    request.principal,
                    now,
                    request.session_expires_at,
                )
                .with_auth_strength(request.auth_strength);
                state.sessions.insert(request.session, record);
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

    /// Consumes a parked request at the consent step without changing any
    /// session.
    ///
    /// # Security Invariant
    ///
    /// The removal happens inside one lock acquisition, so one parked request
    /// produces at most one grant and a second submit of the same handle
    /// reports [`Retrieved::Unknown`]. The method reads no session and writes
    /// no session, so a caller cannot use it to extend one.
    fn consume(&self, handle: ParkedHandle, now: Timestamp) -> PortFuture<'_, Retrieved> {
        Box::pin(async move {
            let mut state = self.lock();
            let live = state
                .parked
                .get(&handle)
                .is_some_and(|entry| is_live(now, entry.expires_at));
            if live {
                match state.parked.remove(&handle) {
                    Some(entry) => Ok(Retrieved::Found(entry.request)),
                    None => Ok(Retrieved::Unknown),
                }
            } else {
                state.parked.remove(&handle);
                Ok(Retrieved::Unknown)
            }
        })
    }

    /// Extends the expiry of a live session monotonically forward.
    ///
    /// # Security Invariant
    ///
    /// The read and write happen inside one lock acquisition, so two
    /// concurrent touches produce one stored session. The expiry moves only
    /// forward, so a request with an older expiry cannot shorten a live
    /// session. A digest that names no live session at `now` is erased and
    /// reports [`Recognized::Unknown`].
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
                    if is_live(now, extended) {
                        let updated = Session::new(
                            session,
                            record.principal().clone(),
                            record.issued_at(),
                            extended,
                        )
                        .with_auth_strength(record.auth_strength());
                        state.sessions.insert(session, updated.clone());
                        Ok(Recognized::Live(updated))
                    } else {
                        state.sessions.remove(&session);
                        Ok(Recognized::Unknown)
                    }
                }
                Some(_) => {
                    state.sessions.remove(&session);
                    Ok(Recognized::Unknown)
                }
                None => Ok(Recognized::Unknown),
            }
        })
    }

    /// Atomically removes a session and reports whether it was live at `now`.
    ///
    /// # Security Invariant
    ///
    /// The removal happens inside one lock acquisition and is keyed by the
    /// digest, so under concurrent calls at most one caller receives
    /// [`Recognized::Live`] and expired sessions are purged so they cannot
    /// reappear.
    fn destroy(&self, session: SessionHash, now: Timestamp) -> PortFuture<'_, Recognized> {
        Box::pin(async move {
            let mut state = self.lock();
            match state.sessions.remove(&session) {
                Some(record) if is_live(now, record.expires_at()) => Ok(Recognized::Live(record)),
                _ => Ok(Recognized::Unknown),
            }
        })
    }

    /// Atomically removes every session belonging to `principal` and returns
    /// the exact number of removed sessions.
    ///
    /// # Security Invariant
    ///
    /// Runs lazily inside one lock acquisition, so concurrent calls count each
    /// destroyed session at most once and leave sessions belonging to other
    /// principals untouched.
    fn destroy_by_principal(&self, principal: PrincipalId) -> PortFuture<'_, u64> {
        Box::pin(async move {
            let mut state = self.lock();
            let before = state.sessions.len();
            state
                .sessions
                .retain(|_, record| record.principal() != &principal);
            let removed = before.saturating_sub(state.sessions.len());
            Ok(removed as u64)
        })
    }
}
