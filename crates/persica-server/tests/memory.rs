//! The in-memory implementations of the split driven ports, driven through
//! port trait objects.
//!
//! Every test reaches the implementation through `&dyn Port`, so the test
//! exercises the contract that a caller in the core sees rather than a method
//! that only the concrete type carries.

use std::collections::HashSet;
use std::sync::Arc;

use carozo::{
    AUTHORIZATION_CODE_LENGTH, AdmissionRequest, AttemptLimiter, Attempts, Audience, Challenge,
    Client, ClientAdmin, ClientId, ClientLookup, ClientPutOutcome, ClientType, CodeBinding,
    CodeHash, Consent, Creation, CredentialStore, CredentialVerifier, Entropy, Grant, GrantId,
    Grants, IDENTIFIER_LENGTH, ParkedRequest, ParkedStep, Principal, PrincipalAdmin, PrincipalId,
    PrincipalLookup, PrincipalName, PrincipalProfile, PrincipalPutOutcome, RandomSource,
    Recognized, Redemption, RegisteredRedirects, Retrieved, Scope, SessionHash, Sessions,
    Timestamp,
};
use persica_server::memory::{
    MemoryAttemptLimiter, MemoryChallengeStore, MemoryClientRegistry, MemoryGrants, MemoryParStore,
    MemoryPrincipalDirectory, MemoryRandomSource, MemoryReplayStore, MemorySessions,
};

/// The identifier of the client that every fixture registers.
const CLIENT: &str = "sample-app";

/// The name and the identifier of the principal that every fixture registers.
const PRINCIPAL: &str = "demo";

/// The scope that every fixture registers.
const SCOPE: &str = "example:read";

/// The audience that every fixture registers.
const AUDIENCE: &str = "https://api.example.test";

/// The redirect value that every fixture registers.
const REDIRECT: &str = "https://client.example/callback";

/// The verifier that the fixture credential carries.
const VERIFIER: &str = "$argon2id$fixture";

/// Builds the registered client.
fn client() -> Client {
    Client::new(
        client_id(),
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("a registered redirect"),
        scope(),
        audience(),
    )
}

/// Parses the registered client identifier.
fn client_id() -> ClientId {
    ClientId::parse(CLIENT).expect("a valid identifier")
}

/// Parses the registered principal identifier.
fn principal_id() -> PrincipalId {
    PrincipalId::parse(PRINCIPAL).expect("a valid identifier")
}

/// Parses a principal name.
fn name(value: &str) -> PrincipalName {
    PrincipalName::parse(value).expect("a valid name")
}

/// Builds the registered principal.
fn principal() -> Principal {
    Principal::new(principal_id(), name(PRINCIPAL))
}

/// Parses the registered scope.
fn scope() -> Scope {
    Scope::parse(SCOPE).expect("a valid scope")
}

/// Parses the registered audience.
fn audience() -> Audience {
    Audience::parse(&[AUDIENCE]).expect("an absolute URI")
}

/// Parses the fixture verifier.
fn verifier() -> CredentialVerifier {
    CredentialVerifier::parse(VERIFIER).expect("a fixture verifier")
}

/// Builds a parked request at one step.
fn parked(step: ParkedStep) -> ParkedRequest {
    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("a registered redirect");
    let redirect = redirects
        .matches(REDIRECT)
        .expect("the registered value matches itself");
    let request = ParkedRequest::new(
        carozo::ClientIdentifier::from(client_id()),
        carozo::GrantedPermissions::from_scope(scope()).expect("non-empty scope"),
        Challenge::parse(&"a".repeat(43)).expect("a valid challenge"),
        redirect,
        None,
    );
    match step {
        ParkedStep::AwaitingSignIn => request,
        ParkedStep::AwaitingConsent { subject, auth } => request.awaiting_consent(subject, auth),
        _ => unreachable!("all parked steps covered"),
    }
}

/// Builds a grant that carries one code digest.
fn grant(id: GrantId, code: CodeHash) -> Grant {
    Grant::new(
        id,
        Consent::new(
            carozo::ClientIdentifier::from(client_id()),
            principal_id(),
            carozo::GrantedPermissions::from_scope(scope()).expect("non-empty scope"),
            audience(),
        ),
        code,
        CodeBinding::new(
            Challenge::parse(&"a".repeat(43)).expect("a valid challenge"),
            RegisteredRedirects::new(ClientType::Native, &["https://client.example/callback"])
                .expect("an https redirect")
                .matches("https://client.example/callback")
                .expect("the registered value matches itself"),
        ),
        Timestamp::from_millis(0),
        Timestamp::from_millis(60_000),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_code_is_open_for_one_caller_over_many_rounds() {
    let source = MemoryRandomSource::new();
    let entropy = Entropy::new(&source);
    let grants = Arc::new(MemoryGrants::new());
    for round in 0u8..32 {
        let id = entropy.grant_id().expect("the source answers");
        let code = CodeHash::from_bytes([round; 32]);
        grants
            .create(grant(id, code))
            .await
            .expect("the consent decision creates the grant");
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let grants = Arc::clone(&grants);
            tasks.push(tokio::spawn(async move {
                let capability: &dyn Grants = &*grants;
                capability.redeem(code).await.expect("the store answers")
            }));
        }
        let mut open = 0u32;
        let mut consumed = 0u32;
        for task in tasks {
            let outcome = task.await.expect("the task completes");
            if let Redemption::Open(found) = &outcome {
                open += 1;
                assert_eq!(found.code(), code);
            } else if let Redemption::Consumed(named) = &outcome {
                consumed += 1;
                assert_eq!(named.as_bytes(), id.as_bytes());
            } else {
                panic!("the redemption reported {outcome}");
            }
        }
        assert_eq!(open, 1, "round {round} opened one grant");
        assert_eq!(consumed, 7, "round {round} reported the replay");
    }
}

#[tokio::test]
async fn a_duplicate_code_is_refused_and_a_revocation_closes_the_code() {
    let grants = MemoryGrants::new();
    let capability: &dyn Grants = &grants;
    let source = MemoryRandomSource::new();
    let entropy = Entropy::new(&source);
    let first = entropy.grant_id().expect("the source answers");
    let second = entropy.grant_id().expect("the source answers");
    let code = CodeHash::from_bytes([4u8; 32]);

    capability
        .create(grant(first, code))
        .await
        .expect("the first grant is created");
    assert_eq!(
        capability.create(grant(second, code)).await,
        Ok(Creation::Duplicate),
        "a code cannot name two grants"
    );

    let absent = capability
        .redeem(CodeHash::from_bytes([5u8; 32]))
        .await
        .expect("the store answers");
    assert!(matches!(absent, Redemption::Unknown));

    capability
        .revoke(first)
        .await
        .expect("the grant is revoked");
    capability
        .revoke(first)
        .await
        .expect("the second revocation succeeds");
    let closed = capability.redeem(code).await.expect("the store answers");
    assert!(matches!(closed, Redemption::Unknown));
}

#[tokio::test]
async fn a_window_admits_five_failures_and_refuses_the_sixth() {
    let limiter = MemoryAttemptLimiter::new();
    let capability: &dyn AttemptLimiter = &limiter;
    for step in 0..5 {
        let verdict = capability
            .attempt(name(PRINCIPAL), Timestamp::from_millis(step))
            .await
            .expect("the limiter answers");
        assert!(matches!(verdict, Attempts::Permitted), "attempt {step}");
    }
    let verdict = capability
        .attempt(name(PRINCIPAL), Timestamp::from_millis(5))
        .await
        .expect("the limiter answers");
    if let Attempts::Exhausted { until } = verdict {
        assert_eq!(until, Timestamp::from_millis(300_004));
    } else {
        panic!("the sixth attempt was admitted");
    }
}

#[tokio::test]
async fn a_success_clears_the_count() {
    let limiter = MemoryAttemptLimiter::new();
    let capability: &dyn AttemptLimiter = &limiter;
    for step in 0..4 {
        capability
            .attempt(name(PRINCIPAL), Timestamp::from_millis(step))
            .await
            .expect("the limiter answers");
    }
    capability
        .clear(name(PRINCIPAL))
        .await
        .expect("the count is cleared");
    for step in 0..5 {
        let verdict = capability
            .attempt(name(PRINCIPAL), Timestamp::from_millis(10 + step))
            .await
            .expect("the limiter answers");
        assert!(matches!(verdict, Attempts::Permitted), "attempt {step}");
    }
    let verdict = capability
        .attempt(name(PRINCIPAL), Timestamp::from_millis(20))
        .await
        .expect("the limiter answers");
    assert!(matches!(verdict, Attempts::Exhausted { .. }));
}

#[tokio::test]
async fn a_window_that_expired_resets_the_count() {
    let limiter = MemoryAttemptLimiter::new();
    let capability: &dyn AttemptLimiter = &limiter;
    for step in 0..5 {
        capability
            .attempt(name(PRINCIPAL), Timestamp::from_millis(step))
            .await
            .expect("the limiter answers");
    }
    let refused = capability
        .attempt(name(PRINCIPAL), Timestamp::from_millis(5))
        .await
        .expect("the limiter answers");
    let Attempts::Exhausted { until } = refused else {
        panic!("the sixth attempt was admitted");
    };
    assert_eq!(until, Timestamp::from_millis(300_004));

    let reset_at = until.as_millis();
    for step in 0..5 {
        let verdict = capability
            .attempt(name(PRINCIPAL), Timestamp::from_millis(reset_at + step))
            .await
            .expect("the limiter answers");
        assert!(matches!(verdict, Attempts::Permitted), "attempt {step}");
    }
    let refused = capability
        .attempt(name(PRINCIPAL), Timestamp::from_millis(reset_at + 5))
        .await
        .expect("the limiter answers");
    if let Attempts::Exhausted { until: next_until } = refused {
        assert_eq!(next_until, Timestamp::from_millis(reset_at + 4 + 300_000));
    } else {
        panic!("the sixth attempt of the second window was admitted");
    }
}

#[tokio::test]
async fn one_handle_admits_once() {
    let store = MemorySessions::new();
    let capability: &dyn Sessions = &store;
    let source = MemoryRandomSource::new();
    let entropy = Entropy::new(&source);
    let handle = entropy.parked_handle().expect("the source answers");
    let next_handle = entropy.parked_handle().expect("the source answers");
    let digest = SessionHash::from_bytes([7u8; 32]);
    let now = Timestamp::from_millis(1_000);
    let parked_exp = Timestamp::from_millis(61_000);
    assert_eq!(
        capability
            .park(
                handle.clone(),
                parked(ParkedStep::AwaitingSignIn),
                now,
                parked_exp,
            )
            .await,
        Ok(Creation::Created)
    );
    assert_eq!(
        capability
            .park(
                handle.clone(),
                parked(ParkedStep::AwaitingSignIn),
                now,
                parked_exp,
            )
            .await,
        Ok(Creation::Duplicate)
    );

    let first = capability
        .admit(AdmissionRequest {
            handle: handle.clone(),
            session: digest,
            principal: principal_id(),
            auth_strength: carozo::AuthStrength::password_only(),
            next_handle: next_handle.clone(),
            now,
            session_expires_at: Timestamp::from_millis(3_601_000),
            parked_expires_at: parked_exp,
        })
        .await
        .expect("the handle admits");
    if let Retrieved::Found(request) = first {
        assert_eq!(
            request.client(),
            &carozo::ClientIdentifier::from(client_id())
        );
        assert_eq!(
            request.step(),
            &ParkedStep::AwaitingConsent {
                subject: principal_id(),
                auth: carozo::AuthContext::new(now, carozo::AuthStrength::password_only()),
            }
        );
    } else {
        panic!("the parked request was not returned");
    }

    let second = capability
        .admit(AdmissionRequest {
            handle,
            session: SessionHash::from_bytes([8u8; 32]),
            principal: principal_id(),
            auth_strength: carozo::AuthStrength::password_only(),
            next_handle: entropy.parked_handle().expect("the source answers"),
            now,
            session_expires_at: Timestamp::from_millis(3_601_000),
            parked_expires_at: parked_exp,
        })
        .await
        .expect("the store answers");
    assert!(matches!(second, Retrieved::Unknown));

    // Submitting a consent-step handle to admit returns Unknown without
    // consuming the consent handle.
    let wrong_step = capability
        .admit(AdmissionRequest {
            handle: next_handle.clone(),
            session: SessionHash::from_bytes([11u8; 32]),
            principal: principal_id(),
            auth_strength: carozo::AuthStrength::password_only(),
            next_handle: entropy.parked_handle().expect("the source answers"),
            now,
            session_expires_at: Timestamp::from_millis(3_601_000),
            parked_expires_at: parked_exp,
        })
        .await
        .expect("the store answers");
    assert!(matches!(wrong_step, Retrieved::Unknown));
    let consumed = capability
        .consume(next_handle, now)
        .await
        .expect("the consent handle survived wrong-step admit");
    assert!(matches!(consumed, Retrieved::Found(_)));

    let touched = capability
        .touch(digest, now, Timestamp::from_millis(7_201_000))
        .await
        .expect("the store answers");
    if let Recognized::Live(session) = touched {
        assert_eq!(session.hash(), digest);
        assert_eq!(session.principal(), &principal_id());
        assert_eq!(session.issued_at(), now);
        assert_eq!(session.expires_at(), Timestamp::from_millis(7_201_000));
    } else {
        panic!("the admitted session is not live");
    }

    let destroyed = capability
        .destroy(digest, now)
        .await
        .expect("the session ends");
    assert!(matches!(destroyed, Recognized::Live(_)));
    let destroyed_again = capability
        .destroy(digest, now)
        .await
        .expect("the second destroy succeeds");
    assert!(matches!(destroyed_again, Recognized::Unknown));
    let after = capability
        .touch(digest, now, Timestamp::from_millis(7_202_000))
        .await
        .expect("the store answers");
    assert!(matches!(after, Recognized::Unknown));
}

#[tokio::test]
async fn an_expired_parked_request_is_unreachable() {
    let store = MemorySessions::new();
    let capability: &dyn Sessions = &store;
    let source = MemoryRandomSource::new();
    let entropy = Entropy::new(&source);
    let handle = entropy.parked_handle().expect("the source answers");
    let next_handle = entropy.parked_handle().expect("the source answers");
    let digest = SessionHash::from_bytes([9u8; 32]);
    capability
        .park(
            handle.clone(),
            parked(ParkedStep::AwaitingSignIn),
            Timestamp::from_millis(1_000),
            Timestamp::from_millis(61_000),
        )
        .await
        .expect("the request is parked");

    let retrieved = capability
        .admit(AdmissionRequest {
            handle,
            session: digest,
            principal: principal_id(),
            auth_strength: carozo::AuthStrength::password_only(),
            next_handle,
            now: Timestamp::from_millis(61_000),
            session_expires_at: Timestamp::from_millis(3_601_000),
            parked_expires_at: Timestamp::from_millis(121_000),
        })
        .await
        .expect("the store answers");
    assert!(matches!(retrieved, Retrieved::Unknown));
    let touched = capability
        .touch(
            digest,
            Timestamp::from_millis(61_000),
            Timestamp::from_millis(3_601_000),
        )
        .await
        .expect("the store answers");
    assert!(matches!(touched, Recognized::Unknown));
}

#[tokio::test]
async fn a_parked_request_is_consumed_once_at_the_consent_step() {
    let store = MemorySessions::new();
    let capability: &dyn Sessions = &store;
    let source = MemoryRandomSource::new();
    let entropy = Entropy::new(&source);
    let handle = entropy.parked_handle().expect("the source answers");
    let consent_step = ParkedStep::AwaitingConsent {
        subject: principal_id(),
        auth: carozo::AuthContext::new(
            Timestamp::from_millis(1_000),
            carozo::AuthStrength::password_only(),
        ),
    };
    capability
        .park(
            handle.clone(),
            parked(consent_step.clone()),
            Timestamp::from_millis(1_000),
            Timestamp::from_millis(61_000),
        )
        .await
        .expect("the request is parked");

    let first = capability
        .consume(handle.clone(), Timestamp::from_millis(1_000))
        .await
        .expect("the store answers");
    if let Retrieved::Found(request) = first {
        assert_eq!(request.step(), &consent_step);
    } else {
        panic!("the parked request was not returned");
    }
    let second = capability
        .consume(handle, Timestamp::from_millis(1_000))
        .await
        .expect("the store answers");
    assert!(matches!(second, Retrieved::Unknown));
}

#[tokio::test]
async fn an_expired_session_is_not_live() {
    let store = MemorySessions::new();
    let capability: &dyn Sessions = &store;
    let source = MemoryRandomSource::new();
    let entropy = Entropy::new(&source);
    let handle = entropy.parked_handle().expect("the source answers");
    let next_handle = entropy.parked_handle().expect("the source answers");
    let digest = SessionHash::from_bytes([10u8; 32]);
    capability
        .park(
            handle.clone(),
            parked(ParkedStep::AwaitingSignIn),
            Timestamp::from_millis(1_000),
            Timestamp::from_millis(61_000),
        )
        .await
        .expect("the request is parked");
    capability
        .admit(AdmissionRequest {
            handle,
            session: digest,
            principal: principal_id(),
            auth_strength: carozo::AuthStrength::password_only(),
            next_handle,
            now: Timestamp::from_millis(1_000),
            session_expires_at: Timestamp::from_millis(3_601_000),
            parked_expires_at: Timestamp::from_millis(61_000),
        })
        .await
        .expect("the handle admits");

    let touched = capability
        .touch(
            digest,
            Timestamp::from_millis(3_601_000),
            Timestamp::from_millis(7_201_000),
        )
        .await
        .expect("the store answers");
    assert!(matches!(touched, Recognized::Unknown));
}

#[test]
fn the_source_emits_distinct_values_of_the_stated_length() {
    let source = MemoryRandomSource::new();
    let capability: &dyn RandomSource = &source;
    let mut identifiers: HashSet<[u8; IDENTIFIER_LENGTH]> = HashSet::new();
    for _ in 0..10_000 {
        let mut bytes = [0u8; IDENTIFIER_LENGTH];
        capability.fill(&mut bytes).expect("the source answers");
        assert!(
            identifiers.insert(bytes),
            "the source repeated an identifier"
        );
    }
    let mut codes: HashSet<[u8; AUTHORIZATION_CODE_LENGTH]> = HashSet::new();
    for _ in 0..1_000 {
        let mut bytes = [0u8; AUTHORIZATION_CODE_LENGTH];
        capability.fill(&mut bytes).expect("the source answers");
        assert!(codes.insert(bytes), "the source repeated a code");
    }
}

#[tokio::test]
async fn an_empty_client_registry_answers_none() {
    let registry =
        MemoryClientRegistry::new(std::iter::empty::<Client>()).expect("an empty registry");
    let capability: &dyn ClientLookup = &registry;
    let found = capability
        .find(client_id())
        .await
        .expect("the empty registry answers");
    assert!(found.is_none());
}

#[tokio::test]
async fn a_registered_client_resolves_and_a_duplicate_is_refused() {
    let registered = client();
    let registry = MemoryClientRegistry::new(vec![registered.clone()]).expect("one registration");
    let capability: &dyn ClientLookup = &registry;
    let found = capability
        .find(client_id())
        .await
        .expect("the registry answers")
        .expect("the client is registered");
    assert_eq!(found.id(), registered.id());
    assert!(MemoryClientRegistry::new(vec![registered.clone(), registered]).is_err());
}

#[tokio::test]
async fn an_empty_principal_directory_answers_none() {
    let directory = MemoryPrincipalDirectory::new(std::iter::empty()).expect("an empty directory");
    let lookup: &dyn PrincipalLookup = &directory;
    let creds: &dyn CredentialStore = &directory;
    let resolved = lookup
        .resolve(name(PRINCIPAL))
        .await
        .expect("the empty directory answers");
    assert!(resolved.is_none());
    let stored = creds
        .verifier(principal_id())
        .await
        .expect("the empty directory answers");
    assert!(stored.is_none());
}

#[tokio::test]
async fn a_registered_principal_resolves_with_its_verifier() {
    let directory =
        MemoryPrincipalDirectory::new(vec![(principal(), verifier())]).expect("one registration");
    let lookup: &dyn PrincipalLookup = &directory;
    let creds: &dyn CredentialStore = &directory;
    let resolved = lookup
        .resolve(name(PRINCIPAL))
        .await
        .expect("the directory answers")
        .expect("the principal is registered");
    assert_eq!(resolved.id(), &principal_id());

    let stored = creds
        .verifier(principal_id())
        .await
        .expect("the directory answers")
        .expect("the verifier is registered");
    assert_eq!(stored.expose(), VERIFIER);
    let again = creds
        .verifier(principal_id())
        .await
        .expect("the directory answers")
        .expect("the second read answers the same verifier");
    assert_eq!(again.expose(), stored.expose());
}

/// Returns a handle whose bytes encode one count.
///
/// The count occupies the last eight bytes, so a test can mint as many distinct
/// handles as it needs without a random source.
fn numbered_handle(count: u64) -> carozo::ParkedHandle {
    let mut bytes = [0u8; IDENTIFIER_LENGTH];
    bytes[IDENTIFIER_LENGTH - 8..].copy_from_slice(&count.to_be_bytes());
    carozo::ParkedHandle::parse(&encode(&bytes)).expect("a minted handle parses")
}

/// Encodes one value as unpadded base64url, which is the handle encoding.
fn encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut window = [0u8; 3];
        window[..chunk.len()].copy_from_slice(chunk);
        let value =
            (u32::from(window[0]) << 16) | (u32::from(window[1]) << 8) | u32::from(window[2]);
        for position in 0..chunk.len() + 1 {
            let index = (value >> (18 - 6 * position)) & 0x3f;
            encoded.push(char::from(ALPHABET[index as usize]));
        }
    }
    encoded
}

#[tokio::test]
async fn an_expired_attempt_window_is_swept_periodically() {
    let limiter = MemoryAttemptLimiter::new();
    let capability: &dyn AttemptLimiter = &limiter;
    let start = Timestamp::from_millis(0);
    capability
        .attempt(name("demo"), start)
        .await
        .expect("the limiter answers");
    assert_eq!(limiter.tracked_names(), 1);

    let later = start
        .checked_add(persica_server::memory::ATTEMPT_WINDOW)
        .expect("the window is in range");
    for _ in 1..persica_server::memory::ATTEMPT_SWEEP_INTERVAL {
        capability
            .attempt(name("other"), later)
            .await
            .expect("the limiter answers");
    }
    assert_eq!(
        limiter.tracked_names(),
        1,
        "periodic sweep reclaimed the expired window without its name returning"
    );
}

#[tokio::test]
async fn unknown_username_flood_refuses_new_names_without_evicting_active_lockouts() {
    let limiter = MemoryAttemptLimiter::new();
    let capability: &dyn AttemptLimiter = &limiter;
    let now = Timestamp::from_millis(0);

    for _ in 0..persica_server::memory::ATTEMPT_LIMIT {
        assert!(matches!(
            capability
                .attempt(name("locked"), now)
                .await
                .expect("the limiter answers"),
            Attempts::Permitted
        ));
    }
    assert!(matches!(
        capability
            .attempt(name("locked"), now)
            .await
            .expect("the limiter answers"),
        Attempts::Exhausted { .. }
    ));

    for index in 1..persica_server::memory::MAX_TRACKED_ATTEMPTS {
        capability
            .attempt(name(&format!("flood-{index}")), now)
            .await
            .expect("the limiter answers");
    }
    assert_eq!(
        limiter.tracked_names(),
        persica_server::memory::MAX_TRACKED_ATTEMPTS
    );

    let unrelated = capability.attempt(name("unrelated"), now).await;
    assert!(
        unrelated.is_err(),
        "capacity-full limiter must fail closed for untracked names: {unrelated:?}"
    );
    assert_eq!(
        limiter.tracked_names(),
        persica_server::memory::MAX_TRACKED_ATTEMPTS,
        "the map stayed within the cap"
    );

    let still_locked = capability
        .attempt(name("locked"), now)
        .await
        .expect("the limiter answers");
    assert!(
        matches!(still_locked, Attempts::Exhausted { .. }),
        "active lockouts survive single-attempt floods"
    );
}

#[tokio::test]
async fn the_parked_map_refuses_when_full_of_live_requests_and_sweeps_expired() {
    let store = MemorySessions::new();
    let capability: &dyn Sessions = &store;
    let now = Timestamp::from_millis(0);
    let expires = now
        .checked_add(carozo::Lifetime::from_millis(60_000))
        .expect("the parked window is in range");
    for index in 0..persica_server::memory::MAX_PARKED_REQUESTS as u64 {
        assert_eq!(
            capability
                .park(
                    numbered_handle(index),
                    parked(ParkedStep::AwaitingSignIn),
                    now,
                    expires,
                )
                .await,
            Ok(Creation::Created)
        );
    }
    assert_eq!(
        store.parked_len(),
        persica_server::memory::MAX_PARKED_REQUESTS,
        "the map is full"
    );

    // When full of live entries, a new park is refused with Unavailable so an
    // unauthenticated flood cannot evict active flows.
    let overflow = capability
        .park(
            numbered_handle(persica_server::memory::MAX_PARKED_REQUESTS as u64),
            parked(ParkedStep::AwaitingSignIn),
            now,
            expires,
        )
        .await;
    assert!(overflow.is_err(), "full live parked map refuses new parks");
    assert_eq!(
        store.parked_len(),
        persica_server::memory::MAX_PARKED_REQUESTS
    );

    // Passing a `now` past expiry directly sweeps expired entries without any
    // intervening call.
    let later = expires
        .checked_add(carozo::Lifetime::from_millis(1))
        .expect("timestamp in range");
    let next_expiry = later
        .checked_add(carozo::Lifetime::from_millis(60_000))
        .expect("timestamp in range");
    assert_eq!(
        capability
            .park(
                numbered_handle(persica_server::memory::MAX_PARKED_REQUESTS as u64),
                parked(ParkedStep::AwaitingSignIn),
                later,
                next_expiry,
            )
            .await,
        Ok(Creation::Created)
    );
    assert_eq!(store.parked_len(), 1);
}

#[tokio::test]
async fn an_expired_session_is_swept_by_the_next_admission() {
    let store = MemorySessions::new();
    let capability: &dyn Sessions = &store;
    let now = Timestamp::from_millis(0);
    let expires = now
        .checked_add(carozo::Lifetime::from_millis(60_000))
        .expect("the session window is in range");
    capability
        .park(
            numbered_handle(1),
            parked(ParkedStep::AwaitingSignIn),
            now,
            expires,
        )
        .await
        .expect("the store parks");
    capability
        .admit(AdmissionRequest {
            handle: numbered_handle(1),
            session: SessionHash::from_bytes([1u8; 32]),
            principal: principal_id(),
            auth_strength: carozo::AuthStrength::password_only(),
            next_handle: numbered_handle(10),
            now,
            session_expires_at: expires,
            parked_expires_at: expires,
        })
        .await
        .expect("the store admits");
    assert_eq!(store.session_len(), 1);

    // Colliding with a live session or live consent handle leaves state unchanged.
    capability
        .park(
            numbered_handle(2),
            parked(ParkedStep::AwaitingSignIn),
            now,
            expires,
        )
        .await
        .expect("the store parks");
    let collision = capability
        .admit(AdmissionRequest {
            handle: numbered_handle(2),
            session: SessionHash::from_bytes([1u8; 32]),
            principal: principal_id(),
            auth_strength: carozo::AuthStrength::password_only(),
            next_handle: numbered_handle(20),
            now,
            session_expires_at: expires,
            parked_expires_at: expires,
        })
        .await;
    assert!(collision.is_err(), "colliding session returns Unavailable");
    let handle_collision = capability
        .admit(AdmissionRequest {
            handle: numbered_handle(2),
            session: SessionHash::from_bytes([2u8; 32]),
            principal: principal_id(),
            auth_strength: carozo::AuthStrength::password_only(),
            next_handle: numbered_handle(10),
            now,
            session_expires_at: expires,
            parked_expires_at: expires,
        })
        .await;
    assert!(
        handle_collision.is_err(),
        "colliding next_handle returns Unavailable"
    );
    // Original handle 2 survived both refused admissions.
    let survived = capability
        .consume(numbered_handle(2), now)
        .await
        .expect("consume answers");
    assert!(matches!(survived, Retrieved::Found(_)));
}

#[tokio::test]
async fn grants_store_bounds_capacity_and_reclaims_revoked_and_expired_first() {
    let grants = MemoryGrants::new();
    let capability: &dyn Grants = &grants;
    let source = MemoryRandomSource::new();
    let entropy = Entropy::new(&source);

    let mut first_id = None;
    for index in 0..persica_server::memory::MAX_GRANTS {
        let id = entropy.grant_id().expect("grant id");
        if first_id.is_none() {
            first_id = Some(id);
        }
        let mut code_bytes = [0u8; 32];
        code_bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
        assert_eq!(
            capability
                .create(grant(id, CodeHash::from_bytes(code_bytes)))
                .await,
            Ok(Creation::Created)
        );
    }
    assert_eq!(grants.grant_len(), persica_server::memory::MAX_GRANTS);

    // Full of live unredeemed grants: creation refuses with Unavailable.
    let extra_id = entropy.grant_id().expect("grant id");
    let overflow = capability
        .create(grant(extra_id, CodeHash::from_bytes([0xffu8; 32])))
        .await;
    assert!(overflow.is_err(), "live unredeemed grants are not evicted");

    // Revoking one grant frees a slot for the next creation.
    capability
        .revoke(first_id.expect("first id"))
        .await
        .expect("revoke succeeds");
    assert_eq!(
        capability
            .create(grant(extra_id, CodeHash::from_bytes([0xffu8; 32])))
            .await,
        Ok(Creation::Created)
    );
    assert_eq!(grants.grant_len(), persica_server::memory::MAX_GRANTS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_split_stores_satisfy_challenge_par_and_replay_conformance() {
    let now = Timestamp::from_millis(1_700_000_000_000);
    let challenges = MemoryChallengeStore::new();
    let par = MemoryParStore::new();
    let replay = MemoryReplayStore::new();

    persica_testkit::conformance::challenge_store(&challenges, now).await;
    persica_testkit::conformance::par_store(&par, now).await;
    persica_testkit::conformance::replay_store(&replay, now).await;
}

#[tokio::test]
async fn memory_client_registry_put_updates_at_capacity_and_refuses_new_overflow() {
    let now = Timestamp::from_millis(1_700_000_000_000);
    let initial: Vec<Client> = (0..persica_server::memory::MAX_CLIENTS)
        .map(|idx| {
            Client::new(
                ClientId::parse(&format!("cap-client-{idx:05}")).expect("valid client id"),
                RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("valid redirect"),
                scope(),
                audience(),
            )
        })
        .collect();
    let registry = MemoryClientRegistry::new(initial).expect("distinct clients");
    let lookup: &dyn ClientLookup = &registry;
    let admin: &dyn ClientAdmin = &registry;

    // Creating a new client at capacity must fail closed with Unavailable.
    let overflow = Client::new(
        ClientId::parse("cap-client-overflow").expect("valid client id"),
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("valid redirect"),
        scope(),
        audience(),
    );
    let err = admin
        .put(overflow, now)
        .await
        .expect_err("inserting past MAX_CLIENTS must fail closed");
    assert_eq!(err.capability, "client_admin");

    // Replacing an existing client at capacity must succeed atomically.
    let replacement = Client::new(
        ClientId::parse("cap-client-00000").expect("valid client id"),
        RegisteredRedirects::new(ClientType::Web, &["https://replaced.example.test/cb"])
            .expect("valid redirect"),
        Scope::parse("example:read example:write").expect("valid scope"),
        audience(),
    );
    assert_eq!(
        admin
            .put(replacement.clone(), now)
            .await
            .expect("updating an existing client at capacity must succeed"),
        ClientPutOutcome::Updated
    );
    assert_eq!(
        lookup
            .find(replacement.registered_id().expect("registered id").clone())
            .await
            .expect("lookup succeeds"),
        Some(replacement)
    );
}

#[tokio::test]
async fn memory_principal_directory_put_updates_at_capacity_and_refuses_new_overflow() {
    let now = Timestamp::from_millis(1_700_000_000_000);
    let base_verifier = verifier();
    let initial: Vec<(Principal, CredentialVerifier)> = (0..persica_server::memory::MAX_PRINCIPALS)
        .map(|idx| {
            let label = format!("cap-principal-{idx:05}");
            (
                Principal::new(
                    PrincipalId::parse(&label).expect("valid id"),
                    PrincipalName::parse(&label).expect("valid name"),
                ),
                base_verifier.clone(),
            )
        })
        .collect();
    let directory = MemoryPrincipalDirectory::new(initial).expect("distinct principals");
    let lookup: &dyn PrincipalLookup = &directory;
    let admin: &dyn PrincipalAdmin = &directory;

    // Creating a new principal without a verifier still reports VerifierRequired.
    let overflow = Principal::new(
        PrincipalId::parse("cap-principal-overflow").expect("valid id"),
        PrincipalName::parse("cap-principal-overflow").expect("valid name"),
    );
    assert_eq!(
        admin
            .put(overflow.clone(), None, now)
            .await
            .expect("missing verifier reports VerifierRequired"),
        PrincipalPutOutcome::VerifierRequired
    );

    // Creating a new principal with a verifier at capacity fails closed with Unavailable.
    let err = admin
        .put(overflow, Some(base_verifier), now)
        .await
        .expect_err("inserting past MAX_PRINCIPALS must fail closed");
    assert_eq!(err.capability, "principal_admin");

    // Updating an existing principal at capacity must succeed atomically.
    let updated = Principal::new(
        PrincipalId::parse("cap-principal-00000").expect("valid id"),
        PrincipalName::parse("cap-principal-renamed").expect("valid name"),
    )
    .with_profile(
        PrincipalProfile::new(Some("At Capacity"), Some("cap@example.test"), true)
            .expect("valid profile"),
    );
    assert_eq!(
        admin
            .put(updated.clone(), None, now)
            .await
            .expect("updating an existing principal at capacity must succeed"),
        PrincipalPutOutcome::Updated
    );
    assert_eq!(
        lookup
            .find(updated.id().clone())
            .await
            .expect("lookup succeeds"),
        Some(updated.clone())
    );
    assert_eq!(
        lookup
            .resolve(updated.name().clone())
            .await
            .expect("resolve renamed principal succeeds"),
        Some(updated)
    );
    assert!(
        lookup
            .resolve(PrincipalName::parse("cap-principal-00000").expect("valid name"))
            .await
            .expect("resolve old name succeeds")
            .is_none()
    );
}
