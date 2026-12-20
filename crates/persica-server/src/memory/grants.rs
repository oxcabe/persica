//! The grant aggregate, its code and token digest indexes, and atomic
//! compare-and-swap transitions in memory.
//!
//! One map holds grants by identifier, a second map indexes authorization-code
//! grants by code digest, and a third map indexes stored access and refresh
//! tokens by domain-separated [`TokenHash`]. Memory growth is strictly bounded
//! by [`MAX_GRANTS`] and [`MAX_TOKENS`].

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use carozo::{
    ActorChain, Audience, AuthorizationDetails, ClientIdentifier, ClientTokenGrant, CodeHash,
    ConfirmationClaim, Consent, Creation, Grant, GrantId, GrantedPermissions, Grants, Issuance,
    IssuedTokens, NonInteractiveGrantKind, PortFuture, PrincipalId, Redemption, RotatedGrant,
    Rotation, RotationEvaluation, RotationRequest, Scope, Timestamp, TokenHash, TokenKind,
    TokenLookup, TokenRecord, TokenSubject, Unavailable,
};

/// The capability name reported when the grant store cannot admit a new record.
const GRANTS_CAPABILITY: &str = "grants";

/// The largest number of grants that [`MemoryGrants`] holds at one time.
///
/// When the store reaches this bound, it purges revoked entries and entries
/// whose code, access tokens, and refresh family (or non-interactive token)
/// have all expired relative to the incoming grant issue time. If every slot
/// holds a live grant, creation refuses with [`Unavailable`] so capacity
/// pressure never evicts live credentials.
pub const MAX_GRANTS: usize = 16_384;

/// The largest number of token-hash rows that [`MemoryGrants`] holds across all
/// grants at one time.
pub const MAX_TOKENS: usize = 65_536;

/// The condition of a stored grant.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Condition {
    /// The authorization code is live and the grant has not been redeemed.
    Open,
    /// The code was redeemed once, or the non-interactive grant was issued.
    Consumed,
    /// The grant is revoked, so no code or token descends from it.
    Revoked,
}

/// One stored token entry indexed by its domain-separated [`TokenHash`].
#[derive(Clone)]
struct StoredToken {
    grant_id: GrantId,
    kind: TokenKind,
    generation: Option<u64>,
    issued_at: Timestamp,
    expires_at: Timestamp,
    rotated_at: Option<Timestamp>,
    confirmation: Option<ConfirmationClaim>,
    scopes: Option<Scope>,
    audience: Option<Audience>,
    authorization_details: Option<AuthorizationDetails>,
}

/// Stored grant payload separating interactive authorization-code grants from
/// non-interactive grants (`client_credentials`, `token_exchange`, and
/// `jwt_bearer`).
enum GrantPayload {
    AuthorizationCode(Box<Grant>),
    NonInteractive {
        client: ClientIdentifier,
        subject: TokenSubject,
        grant_kind: NonInteractiveGrantKind,
        permissions: GrantedPermissions,
        audience: Audience,
        actor_chain: Option<ActorChain>,
        expires_at: Timestamp,
    },
}

impl GrantPayload {
    fn client(&self) -> &ClientIdentifier {
        match self {
            GrantPayload::AuthorizationCode(grant) => grant.consent().client(),
            GrantPayload::NonInteractive { client, .. } => client,
        }
    }

    fn expiry_ceiling(&self) -> Timestamp {
        match self {
            GrantPayload::AuthorizationCode(grant) => grant.code_expires_at(),
            GrantPayload::NonInteractive { expires_at, .. } => *expires_at,
        }
    }
}

/// One stored grant, its condition, and its token-family metadata.
struct Record {
    payload: GrantPayload,
    condition: Condition,
    tokens_issued: bool,
    /// Absolute expiry of the refresh family when one was opened.
    refresh_expires_at: Option<Timestamp>,
    /// Latest expiry among all access tokens issued under this grant.
    max_access_expires_at: Option<Timestamp>,
    /// All token digests owned by this grant, for O(1) removal during pruning
    /// and clean reclamation.
    token_hashes: HashSet<TokenHash>,
}

impl Record {
    /// Reports whether this grant currently holds an active unexpired refresh
    /// family at `now`.
    fn has_live_refresh(&self, now: Timestamp) -> bool {
        self.condition == Condition::Consumed
            && self
                .refresh_expires_at
                .is_some_and(|exp| exp.as_millis() > now.as_millis())
    }

    /// Advances the tracked access-token expiry ceiling monotonically.
    fn record_access_expiry(&mut self, expires_at: Timestamp) {
        self.max_access_expires_at = Some(match self.max_access_expires_at {
            Some(existing) if existing.as_millis() >= expires_at.as_millis() => existing,
            _ => expires_at,
        });
    }
}

/// The grants by identifier, the code-digest index, and the token-digest index.
struct State {
    grants: HashMap<GrantId, Record>,
    codes: HashMap<CodeHash, GrantId>,
    tokens: HashMap<TokenHash, StoredToken>,
}

impl State {
    /// Removes a grant together with its code-digest and token-digest entries.
    fn remove_grant(&mut self, id: &GrantId) {
        if let Some(record) = self.grants.remove(id) {
            if let GrantPayload::AuthorizationCode(ref grant) = record.payload {
                self.codes.remove(&grant.code());
            }
            for hash in record.token_hashes {
                self.tokens.remove(&hash);
            }
        }
    }

    /// Reclaims expired access-token digests across all grants to free slots in
    /// `tokens` without disturbing active or rotated refresh-token history.
    fn prune_expired_access_tokens(&mut self, now: Timestamp) {
        let expired: Vec<(TokenHash, GrantId)> = self
            .tokens
            .iter()
            .filter(|(_, token)| {
                token.kind == TokenKind::Access && token.expires_at.as_millis() <= now.as_millis()
            })
            .map(|(hash, token)| (*hash, token.grant_id))
            .collect();
        for (hash, grant_id) in expired {
            self.tokens.remove(&hash);
            if let Some(record) = self.grants.get_mut(&grant_id) {
                record.token_hashes.remove(&hash);
            }
        }
    }

    /// Purges all revoked grants and their owned code and token digests.
    fn purge_revoked_grants(&mut self) {
        let revoked: Vec<GrantId> = self
            .grants
            .iter()
            .filter(|(_, record)| record.condition == Condition::Revoked)
            .map(|(id, _)| *id)
            .collect();
        for id in revoked {
            self.remove_grant(&id);
        }
    }

    /// Purges grants whose code, access tokens, and refresh family (or
    /// non-interactive token) have all expired at or before `now`, skipping
    /// `protected` when present.
    ///
    /// Live unredeemed grants, grants with live access tokens, and grants
    /// holding an active refresh family are never evicted.
    fn purge_expired_grants(&mut self, now: Timestamp, protected: Option<GrantId>) {
        let expired: Vec<GrantId> = self
            .grants
            .iter()
            .filter(|(id, record)| {
                protected != Some(**id)
                    && record.payload.expiry_ceiling().as_millis() <= now.as_millis()
                    && !record.has_live_refresh(now)
                    && record
                        .max_access_expires_at
                        .is_none_or(|exp| exp.as_millis() <= now.as_millis())
            })
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.remove_grant(&id);
        }
    }

    /// Ensures space for `needed` additional token entries up to `max_tokens`,
    /// pruning expired access tokens first, then revoked grants, and finally
    /// grants whose code and refresh family (or non-interactive token) have
    /// expired at or before `now`.
    fn ensure_token_capacity_with_limit(
        &mut self,
        needed: usize,
        now: Timestamp,
        protected: Option<GrantId>,
        max_tokens: usize,
    ) -> bool {
        if self.tokens.len().saturating_add(needed) <= max_tokens {
            return true;
        }
        self.prune_expired_access_tokens(now);
        if self.tokens.len().saturating_add(needed) <= max_tokens {
            return true;
        }
        self.purge_revoked_grants();
        if self.tokens.len().saturating_add(needed) <= max_tokens {
            return true;
        }
        self.purge_expired_grants(now, protected);
        self.tokens.len().saturating_add(needed) <= max_tokens
    }

    /// Ensures space for `needed` additional token entries up to
    /// [`MAX_TOKENS`].
    fn ensure_token_capacity(
        &mut self,
        needed: usize,
        now: Timestamp,
        protected: Option<GrantId>,
    ) -> bool {
        self.ensure_token_capacity_with_limit(needed, now, protected, MAX_TOKENS)
    }

    /// Reclaims space when the store reaches [`MAX_GRANTS`], returning `true`
    /// when a slot is free for the new grant.
    ///
    /// Purges revoked grants first and then grants whose code, access tokens,
    /// and refresh family (or non-interactive token) have all expired at or
    /// before `now`. Live grants are never evicted.
    fn reclaim_for_insert(&mut self, now: Timestamp) -> bool {
        if self.grants.len() < MAX_GRANTS {
            return true;
        }

        self.purge_revoked_grants();
        if self.grants.len() < MAX_GRANTS {
            return true;
        }

        self.purge_expired_grants(now, None);
        self.grants.len() < MAX_GRANTS
    }
}

/// A bounded grant store that holds the aggregate and its token family in
/// memory.
///
/// # Security Invariant
///
/// The store holds only one-way digests of codes and tokens, never plaintext
/// credentials. Every transition acquires one lock and commits atomically, so
/// concurrent redemptions, rotations, and revocations serialize strictly.
pub struct MemoryGrants {
    state: Mutex<State>,
}

impl MemoryGrants {
    /// Creates an empty in-memory grant store.
    #[must_use]
    pub fn new() -> MemoryGrants {
        MemoryGrants {
            state: Mutex::new(State {
                grants: HashMap::new(),
                codes: HashMap::new(),
                tokens: HashMap::new(),
            }),
        }
    }

    /// Returns the number of grants currently stored in memory.
    #[must_use]
    pub fn grant_len(&self) -> usize {
        self.lock().grants.len()
    }

    /// Acquires the mutex, recovering from poisoning cleanly because every
    /// transition mutates all maps together inside one lock scope.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for MemoryGrants {
    fn default() -> MemoryGrants {
        MemoryGrants::new()
    }
}

impl Grants for MemoryGrants {
    fn create(&self, grant: Grant) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.lock();
            if state.codes.contains_key(&grant.code()) || state.grants.contains_key(grant.id()) {
                Ok(Creation::Duplicate)
            } else if !state.reclaim_for_insert(grant.issued_at()) {
                Err(Unavailable::new(GRANTS_CAPABILITY))
            } else {
                let id = *grant.id();
                state.codes.insert(grant.code(), id);
                state.grants.insert(
                    id,
                    Record {
                        payload: GrantPayload::AuthorizationCode(Box::new(grant)),
                        condition: Condition::Open,
                        tokens_issued: false,
                        refresh_expires_at: None,
                        max_access_expires_at: None,
                        token_hashes: HashSet::new(),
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
                        Condition::Open => match &record.payload {
                            GrantPayload::AuthorizationCode(grant) => {
                                let cloned = (**grant).clone();
                                record.condition = Condition::Consumed;
                                Redemption::Open(Box::new(cloned))
                            }
                            GrantPayload::NonInteractive { .. } => Redemption::Unknown,
                        },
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
            if record.condition != Condition::Consumed
                || !matches!(record.payload, GrantPayload::AuthorizationCode(_))
            {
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

            let needed = if tokens.refresh().is_some() { 2 } else { 1 };
            if !state.ensure_token_capacity(needed, tokens.issued_at(), Some(grant)) {
                return Err(Unavailable::new(GRANTS_CAPABILITY));
            }

            state.tokens.insert(
                tokens.access(),
                StoredToken {
                    grant_id: grant,
                    kind: TokenKind::Access,
                    generation: None,
                    issued_at: tokens.issued_at(),
                    expires_at: tokens.access_expires_at(),
                    rotated_at: None,
                    confirmation: tokens.access_confirmation().cloned(),
                    scopes: None,
                    audience: tokens.access_audience().cloned(),
                    authorization_details: None,
                },
            );
            let mut refresh_expires_at = None;
            let mut refresh_hash_inserted = None;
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
                        confirmation: refresh.confirmation().cloned(),
                        scopes: None,
                        audience: None,
                        authorization_details: None,
                    },
                );
                refresh_hash_inserted = Some(refresh.hash());
                refresh_expires_at = Some(refresh.expires_at());
            }

            if let Some(record) = state.grants.get_mut(&grant) {
                record.tokens_issued = true;
                record.refresh_expires_at = refresh_expires_at;
                record.record_access_expiry(tokens.access_expires_at());
                record.token_hashes.insert(tokens.access());
                if let Some(refresh_hash) = refresh_hash_inserted {
                    record.token_hashes.insert(refresh_hash);
                }
            }
            Ok(Issuance::Issued)
        })
    }

    fn rotate(&self, request: RotationRequest) -> PortFuture<'_, Rotation> {
        Box::pin(async move {
            let mut state = self.lock();
            let Some(presented_token) = state.tokens.get(&request.presented()).cloned() else {
                return Ok(Rotation::Unknown);
            };
            if presented_token.kind != TokenKind::Refresh {
                return Ok(Rotation::Unknown);
            }
            let grant_id = presented_token.grant_id;
            let Some(record) = state.grants.get(&grant_id) else {
                return Ok(Rotation::Unknown);
            };
            if record.condition == Condition::Revoked {
                return Ok(Rotation::Unknown);
            }
            if presented_token.rotated_at.is_some() {
                if let Some(record) = state.grants.get_mut(&grant_id) {
                    record.condition = Condition::Revoked;
                }
                return Ok(Rotation::Replayed(grant_id));
            }

            let GrantPayload::AuthorizationCode(ref grant) = record.payload else {
                return Ok(Rotation::Unknown);
            };
            let consent = grant.consent().clone();
            let auth = grant.auth_context();
            let next_generation = match request.evaluate(
                grant_id,
                &consent,
                presented_token.expires_at,
                presented_token.generation.unwrap_or(0),
                presented_token.confirmation.as_ref(),
            ) {
                RotationEvaluation::Ready {
                    next_generation, ..
                } => next_generation,
                RotationEvaluation::Denied(denial) => return Ok(denial),
                RotationEvaluation::GenerationOverflow => {
                    return Err(Unavailable::new(GRANTS_CAPABILITY));
                }
                _ => return Err(Unavailable::new(GRANTS_CAPABILITY)),
            };
            if state.tokens.contains_key(&request.next_refresh())
                || state.tokens.contains_key(&request.next_access())
            {
                return Ok(Rotation::Duplicate);
            }
            if !state.ensure_token_capacity(2, request.now(), Some(grant_id)) {
                return Err(Unavailable::new(GRANTS_CAPABILITY));
            }

            if let Some(stored) = state.tokens.get_mut(&request.presented()) {
                stored.rotated_at = Some(request.now());
            }
            state.tokens.insert(
                request.next_refresh(),
                StoredToken {
                    grant_id,
                    kind: TokenKind::Refresh,
                    generation: Some(next_generation),
                    issued_at: request.now(),
                    expires_at: presented_token.expires_at,
                    rotated_at: None,
                    confirmation: presented_token.confirmation.clone(),
                    scopes: None,
                    audience: None,
                    authorization_details: None,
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
                    confirmation: request.next_access_confirmation().cloned(),
                    scopes: request.requested_scope().cloned(),
                    audience: request.requested_audience().cloned(),
                    authorization_details: request.requested_authorization_details().cloned(),
                },
            );
            if let Some(record) = state.grants.get_mut(&grant_id) {
                record.record_access_expiry(request.access_expires_at());
                record.token_hashes.insert(request.next_refresh());
                record.token_hashes.insert(request.next_access());
            }

            Ok(Rotation::Rotated(RotatedGrant::new(
                grant_id,
                consent,
                next_generation,
                presented_token.expires_at,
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
            let Some(record) = state.grants.get(&token.grant_id) else {
                return Ok(TokenLookup::Unknown);
            };
            if record.condition == Condition::Revoked
                || (token.kind == TokenKind::Refresh && token.rotated_at.is_some())
            {
                Ok(TokenLookup::Inactive {
                    grant_id: token.grant_id,
                    client: record.payload.client().clone(),
                    kind: token.kind,
                })
            } else {
                let resolved = match &record.payload {
                    GrantPayload::AuthorizationCode(grant) => {
                        let base = grant.consent();
                        let effective_audience = token
                            .audience
                            .clone()
                            .unwrap_or_else(|| base.audience().clone());
                        let effective_scopes = token
                            .scopes
                            .clone()
                            .unwrap_or_else(|| base.permissions().scopes().clone());
                        let effective_details = token
                            .authorization_details
                            .clone()
                            .or_else(|| base.permissions().authorization_details().cloned());
                        let effective_permissions =
                            GrantedPermissions::try_new(effective_scopes, effective_details)
                                .unwrap_or_else(|_| base.permissions().clone());
                        let consent = Consent::new(
                            base.client().clone(),
                            base.principal().clone(),
                            effective_permissions,
                            effective_audience,
                        );
                        TokenRecord::for_principal(
                            token.grant_id,
                            consent,
                            token.kind,
                            token.issued_at,
                            token.expires_at,
                        )
                        .with_auth_context(grant.auth_context())
                    }
                    GrantPayload::NonInteractive {
                        client,
                        subject,
                        grant_kind,
                        permissions,
                        audience,
                        actor_chain,
                        ..
                    } => {
                        let effective_scopes = token
                            .scopes
                            .clone()
                            .unwrap_or_else(|| permissions.scopes().clone());
                        let effective_details = token
                            .authorization_details
                            .clone()
                            .or_else(|| permissions.authorization_details().cloned());
                        let effective_permissions =
                            GrantedPermissions::try_new(effective_scopes, effective_details)
                                .unwrap_or_else(|_| permissions.clone());
                        TokenRecord::for_non_interactive(
                            token.grant_id,
                            client.clone(),
                            subject.clone(),
                            *grant_kind,
                            effective_permissions,
                            token.audience.clone().unwrap_or_else(|| audience.clone()),
                            token.issued_at,
                            token.expires_at,
                        )
                        .with_actor_chain(actor_chain.clone())
                    }
                };
                Ok(TokenLookup::Active(
                    resolved.with_confirmation(token.confirmation.clone()),
                ))
            }
        })
    }

    fn revoke(&self, grant: GrantId) -> PortFuture<'_, ()> {
        Box::pin(async move {
            let mut state = self.lock();
            if let Some(record) = state.grants.get_mut(&grant) {
                record.condition = Condition::Revoked;
            }
            Ok(())
        })
    }

    fn revoke_by_client(&self, client: ClientIdentifier) -> PortFuture<'_, u64> {
        Box::pin(async move {
            let mut state = self.lock();
            let mut revoked: u64 = 0;
            for record in state.grants.values_mut() {
                if record.payload.client() == &client && record.condition != Condition::Revoked {
                    record.condition = Condition::Revoked;
                    revoked += 1;
                }
            }
            Ok(revoked)
        })
    }

    fn revoke_by_principal(&self, principal: PrincipalId) -> PortFuture<'_, u64> {
        Box::pin(async move {
            let mut state = self.lock();
            let mut revoked: u64 = 0;
            for record in state.grants.values_mut() {
                let owned_by_principal = match &record.payload {
                    GrantPayload::AuthorizationCode(grant) => {
                        grant.consent().principal() == &principal
                    }
                    GrantPayload::NonInteractive {
                        subject: TokenSubject::Principal(subject_principal),
                        ..
                    } => subject_principal == &principal,
                    GrantPayload::NonInteractive { .. } => false,
                };
                if owned_by_principal && record.condition != Condition::Revoked {
                    record.condition = Condition::Revoked;
                    revoked += 1;
                }
            }
            Ok(revoked)
        })
    }

    fn issue_client_token(&self, grant: ClientTokenGrant) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut state = self.lock();
            if state.grants.contains_key(grant.id()) || state.tokens.contains_key(&grant.access()) {
                Ok(Creation::Duplicate)
            } else if !state.reclaim_for_insert(grant.issued_at())
                || !state.ensure_token_capacity(1, grant.issued_at(), None)
            {
                Err(Unavailable::new(GRANTS_CAPABILITY))
            } else {
                let grant_id = *grant.id();
                let access = grant.access();
                state.tokens.insert(
                    access,
                    StoredToken {
                        grant_id,
                        kind: TokenKind::Access,
                        generation: None,
                        issued_at: grant.issued_at(),
                        expires_at: grant.expires_at(),
                        rotated_at: None,
                        confirmation: grant.confirmation().cloned(),
                        scopes: None,
                        audience: None,
                        authorization_details: None,
                    },
                );
                state.grants.insert(
                    grant_id,
                    Record {
                        payload: GrantPayload::NonInteractive {
                            client: grant.client().clone(),
                            subject: grant.subject().clone(),
                            grant_kind: grant.grant_kind(),
                            permissions: grant.permissions().clone(),
                            audience: grant.audience().clone(),
                            actor_chain: grant.actor_chain().cloned(),
                            expires_at: grant.expires_at(),
                        },
                        condition: Condition::Consumed,
                        tokens_issued: true,
                        refresh_expires_at: None,
                        max_access_expires_at: Some(grant.expires_at()),
                        token_hashes: HashSet::from([access]),
                    },
                );
                Ok(Creation::Created)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use carozo::{
        Challenge, ClientId, ClientType, CodeBinding, DIGEST_LENGTH, IDENTIFIER_LENGTH,
        IssuedRefreshToken, RegisteredRedirects, Scope,
    };

    use super::*;

    fn make_grant(seed: u8, issued_ms: i64, code_exp_ms: i64) -> Grant {
        let client = ClientIdentifier::from(ClientId::parse("mem-app").expect("client id"));
        let consent = Consent::new(
            client,
            PrincipalId::parse("demo").expect("principal"),
            GrantedPermissions::from_scope(Scope::parse("openid example:read").expect("scope"))
                .expect("non-empty scope"),
            Audience::parse(&["https://api.example.test"]).expect("audience"),
        );
        let redirects = RegisteredRedirects::new(ClientType::Web, &["https://app.example/cb"])
            .expect("redirects");
        let redirect = redirects.matches("https://app.example/cb").expect("match");
        let binding = CodeBinding::new(
            Challenge::parse(&"a".repeat(43)).expect("challenge"),
            redirect,
        );
        Grant::new(
            GrantId::from_bytes([seed; IDENTIFIER_LENGTH]),
            consent,
            CodeHash::from_bytes([seed; DIGEST_LENGTH]),
            binding,
            Timestamp::from_millis(issued_ms),
            Timestamp::from_millis(code_exp_ms),
        )
    }

    #[tokio::test]
    async fn ensure_token_capacity_reclaims_revoked_and_expired_refresh_grants_while_preserving_live_grants()
     {
        let store = MemoryGrants::new();

        // 1. Live unredeemed grant (must NEVER be evicted).
        let open_grant = make_grant(0x01, 1_000, 100_000);
        assert_eq!(
            store.create(open_grant.clone()).await,
            Ok(Creation::Created)
        );

        // 2. Active refresh-family grant (must NEVER be evicted).
        let live_grant = make_grant(0x02, 1_000, 10_000);
        assert_eq!(
            store.create(live_grant.clone()).await,
            Ok(Creation::Created)
        );
        assert!(matches!(
            store.redeem(live_grant.code()).await,
            Ok(Redemption::Open(_))
        ));
        let live_access = TokenHash::from_bytes([0x21; DIGEST_LENGTH]);
        let live_refresh = TokenHash::from_bytes([0x22; DIGEST_LENGTH]);
        assert_eq!(
            store
                .issue(
                    *live_grant.id(),
                    IssuedTokens::new(
                        Some(IssuedRefreshToken::new(
                            live_refresh,
                            Timestamp::from_millis(300_000),
                        )),
                        live_access,
                        Timestamp::from_millis(200_000),
                        Timestamp::from_millis(2_000),
                    ),
                )
                .await,
            Ok(Issuance::Issued)
        );

        // 3. Revoked grant holding a refresh token (must be reclaimed first).
        let revoked_grant = make_grant(0x03, 1_000, 10_000);
        assert_eq!(
            store.create(revoked_grant.clone()).await,
            Ok(Creation::Created)
        );
        assert!(matches!(
            store.redeem(revoked_grant.code()).await,
            Ok(Redemption::Open(_))
        ));
        let revoked_access = TokenHash::from_bytes([0x31; DIGEST_LENGTH]);
        let revoked_refresh = TokenHash::from_bytes([0x32; DIGEST_LENGTH]);
        assert_eq!(
            store
                .issue(
                    *revoked_grant.id(),
                    IssuedTokens::new(
                        Some(IssuedRefreshToken::new(
                            revoked_refresh,
                            Timestamp::from_millis(300_000),
                        )),
                        revoked_access,
                        Timestamp::from_millis(200_000),
                        Timestamp::from_millis(2_000),
                    ),
                )
                .await,
            Ok(Issuance::Issued)
        );
        store.revoke(*revoked_grant.id()).await.expect("revoke");

        // 4. Expired refresh-family grant where code, access, and refresh
        //    all expired by t = 50_000 (must be reclaimed when needed).
        let expired_grant = make_grant(0x04, 1_000, 10_000);
        assert_eq!(
            store.create(expired_grant.clone()).await,
            Ok(Creation::Created)
        );
        assert!(matches!(
            store.redeem(expired_grant.code()).await,
            Ok(Redemption::Open(_))
        ));
        let expired_access = TokenHash::from_bytes([0x41; DIGEST_LENGTH]);
        let expired_refresh = TokenHash::from_bytes([0x42; DIGEST_LENGTH]);
        assert_eq!(
            store
                .issue(
                    *expired_grant.id(),
                    IssuedTokens::new(
                        Some(IssuedRefreshToken::new(
                            expired_refresh,
                            Timestamp::from_millis(40_000),
                        )),
                        expired_access,
                        Timestamp::from_millis(30_000),
                        Timestamp::from_millis(2_000),
                    ),
                )
                .await,
            Ok(Issuance::Issued)
        );

        // We hold 4 grants (far below MAX_GRANTS) and 6 tokens (2 live, 2 revoked, 2 expired).
        assert_eq!(store.grant_len(), 4);

        // Requesting 2 slots under a simulated token ceiling of 4 must reclaim
        // both the revoked grant and expired refresh grant while leaving the
        // open grant and live refresh family intact.
        {
            let mut state = store.lock();
            assert_eq!(state.tokens.len(), 6);
            assert!(state.ensure_token_capacity_with_limit(
                2,
                Timestamp::from_millis(50_000),
                Some(*live_grant.id()),
                4,
            ));
            assert_eq!(state.tokens.len(), 2);
            assert!(state.grants.contains_key(open_grant.id()));
            assert!(state.grants.contains_key(live_grant.id()));
            assert!(!state.grants.contains_key(revoked_grant.id()));
            assert!(!state.grants.contains_key(expired_grant.id()));
        }

        // Verify live refresh grant still resolves cleanly and open grant still redeems.
        assert!(matches!(
            store.resolve(live_refresh).await,
            Ok(TokenLookup::Active(_))
        ));
        assert!(matches!(
            store.redeem(open_grant.code()).await,
            Ok(Redemption::Open(_))
        ));
    }

    #[tokio::test]
    async fn non_refresh_access_token_survives_past_code_expiry_during_purge() {
        let store = MemoryGrants::new();
        // Code expires after 60 seconds, while the access token lives for 300 seconds.
        let grant = make_grant(0x10, 1_000, 61_000);
        assert_eq!(store.create(grant.clone()).await, Ok(Creation::Created));
        assert!(matches!(
            store.redeem(grant.code()).await,
            Ok(Redemption::Open(_))
        ));
        let access_hash = TokenHash::from_bytes([0x11; DIGEST_LENGTH]);
        assert_eq!(
            store
                .issue(
                    *grant.id(),
                    IssuedTokens::new(
                        None,
                        access_hash,
                        Timestamp::from_millis(301_000),
                        Timestamp::from_millis(2_000),
                    ),
                )
                .await,
            Ok(Issuance::Issued)
        );

        // At t = 120_000 the code is expired, but the access token is still live.
        {
            let mut state = store.lock();
            state.purge_expired_grants(Timestamp::from_millis(120_000), None);
            assert!(
                state.grants.contains_key(grant.id()),
                "grant with live access token must survive past code expiry"
            );
        }
        assert!(matches!(
            store.resolve(access_hash).await,
            Ok(TokenLookup::Active(_))
        ));

        // Once the access token also expires at t = 301_000, the grant is eligible for purge.
        {
            let mut state = store.lock();
            state.purge_expired_grants(Timestamp::from_millis(301_000), None);
            assert!(
                !state.grants.contains_key(grant.id()),
                "fully expired grant must be purged once access token expires"
            );
        }
    }

    #[tokio::test]
    async fn live_non_interactive_grants_are_never_evicted_at_capacity() {
        let store = MemoryGrants::new();
        let client = ClientId::parse("service-client").expect("client id");
        let permissions =
            GrantedPermissions::from_scope(Scope::parse("example:read").expect("scope"))
                .expect("non-empty scope");
        let audience = Audience::parse(&["https://api.example.test"]).expect("audience");
        let issued_at = Timestamp::from_millis(1_000);
        let expires_at = Timestamp::from_millis(300_000);

        let mut first_token = None;
        for index in 0..MAX_GRANTS {
            let mut id_bytes = [0u8; IDENTIFIER_LENGTH];
            id_bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
            let mut token_bytes = [0u8; DIGEST_LENGTH];
            token_bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
            let token_hash = TokenHash::from_bytes(token_bytes);
            if first_token.is_none() {
                first_token = Some(token_hash);
            }
            let grant = ClientTokenGrant::new(
                GrantId::from_bytes(id_bytes),
                client.clone(),
                permissions.clone(),
                audience.clone(),
                token_hash,
                issued_at,
                expires_at,
            );
            assert_eq!(store.issue_client_token(grant).await, Ok(Creation::Created));
        }
        assert_eq!(store.grant_len(), MAX_GRANTS);

        // Attempting one more insert while all grants are live fails closed.
        let overflow_grant = ClientTokenGrant::new(
            GrantId::from_bytes([0xff; IDENTIFIER_LENGTH]),
            client,
            permissions,
            audience,
            TokenHash::from_bytes([0xff; DIGEST_LENGTH]),
            Timestamp::from_millis(2_000),
            expires_at,
        );
        assert_eq!(
            store.issue_client_token(overflow_grant).await,
            Err(Unavailable::new(GRANTS_CAPABILITY))
        );
        assert_eq!(store.grant_len(), MAX_GRANTS);

        // The oldest live non-interactive token still resolves as active.
        assert!(matches!(
            store.resolve(first_token.expect("first token")).await,
            Ok(TokenLookup::Active(_))
        ));
    }

    #[tokio::test]
    async fn rotate_persists_narrowed_scopes_on_access_token_and_preserves_consent_on_refresh() {
        let store = MemoryGrants::new();
        let grant = make_grant(0x55, 1_000, 61_000);
        let client = grant.consent().client().clone();
        assert_eq!(store.create(grant.clone()).await, Ok(Creation::Created));
        assert!(matches!(
            store.redeem(grant.code()).await,
            Ok(Redemption::Open(_))
        ));
        let initial_access = TokenHash::from_bytes([0x56; DIGEST_LENGTH]);
        let initial_refresh = TokenHash::from_bytes([0x57; DIGEST_LENGTH]);
        assert_eq!(
            store
                .issue(
                    *grant.id(),
                    IssuedTokens::new(
                        Some(IssuedRefreshToken::new(
                            initial_refresh,
                            Timestamp::from_millis(600_000),
                        )),
                        initial_access,
                        Timestamp::from_millis(300_000),
                        Timestamp::from_millis(2_000),
                    ),
                )
                .await,
            Ok(Issuance::Issued)
        );

        let narrowed = Scope::parse("example:read").expect("valid narrowed scope");
        let next_refresh = TokenHash::from_bytes([0x58; DIGEST_LENGTH]);
        let next_access = TokenHash::from_bytes([0x59; DIGEST_LENGTH]);
        let rotation = store
            .rotate(RotationRequest::new(
                initial_refresh,
                client,
                Some(narrowed.clone()),
                next_refresh,
                next_access,
                Timestamp::from_millis(400_000),
                Timestamp::from_millis(5_000),
            ))
            .await
            .expect("rotate succeeds");
        assert!(matches!(rotation, Rotation::Rotated(_)));

        let TokenLookup::Active(access_record) =
            store.resolve(next_access).await.expect("resolve access")
        else {
            panic!("rotated access token must resolve as active");
        };
        assert_eq!(access_record.scopes(), &narrowed);

        let TokenLookup::Active(refresh_record) =
            store.resolve(next_refresh).await.expect("resolve refresh")
        else {
            panic!("rotated refresh token must resolve as active");
        };
        assert_eq!(refresh_record.scopes(), grant.consent().scopes());
    }
}
