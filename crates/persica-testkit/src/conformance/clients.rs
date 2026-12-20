//! Conformance suite for [`ClientLookup`] and [`ClientAdmin`].

use std::sync::Barrier;

use carozo::{
    AllowedGrants, Audience, CertThumbprint, Client, ClientAdmin, ClientAuth,
    ClientCertThumbprintSet, ClientGrant, ClientId, ClientLifecycle, ClientLookup,
    ClientPublicKeySet, ClientPutOutcome, ClientSecretHash, ClientSpec, ClientStatus, ClientType,
    Creation, DelegationPolicy, Deletion, FederatedWorkloadBinding, JwksUpdateOutcome, Lifetime,
    MAX_DISCOVERY_TOKENS, OwnerContact, RegisteredRedirects, Scope, StatusUpdateOutcome,
    SubjectMatchRule, Timestamp, TlsClientAuthSubject, TokenBindingPolicy, TrustedIssuerId,
    Unavailable, WorkloadGovernance,
};
use tokio::runtime::Handle;

use super::helpers::{
    AUDIENCE, CALLERS, ROUNDS, SCOPE, at, ed25519_public_key, es256_public_key, require_send,
};
use super::lazy::client_admin_lazy_future;

/// Candidate identifiers for clients that no registry holds.
const ABSENT_CLIENTS: [&str; 2] = ["conformance-absent", "conformance-missing"];

/// Exercises the discovery scope limit on an empty registry.
///
/// Run the suite on a multi-thread Tokio runtime so that it can drive I/O
/// while scoped threads race the two writes. The suite leaves the registry at
/// the limit with `scope:0` and `scope:1` available for other registrations.
///
/// # Security invariant
///
/// Concurrent writers cannot claim the last scope twice. A failed replacement
/// preserves the registered policy, including scopes that other clients share.
///
/// # Panics
///
/// Panics if the runtime uses a single thread, the registry rejects an
/// admissible policy, or the registry exceeds the limit.
pub async fn client_scope_capacity(
    lookup: &dyn ClientLookup,
    admin: &dyn ClientAdmin,
    now: Timestamp,
) {
    fn client(id: &str, scopes: &str) -> Client {
        Client::new(
            ClientId::parse(id).expect("client identifier"),
            RegisteredRedirects::new(ClientType::Web, &["https://example.test/cb"])
                .expect("redirect"),
            Scope::parse(scopes).expect("registered scopes"),
            Audience::parse_single(AUDIENCE).expect("audience"),
        )
    }

    let runtime = Handle::current();
    assert_eq!(
        runtime.runtime_flavor(),
        tokio::runtime::RuntimeFlavor::MultiThread,
        "concurrent client writes require a multi-thread runtime"
    );
    let tokens: Vec<_> = (0..MAX_DISCOVERY_TOKENS - 1)
        .map(|index| format!("scope:{index}"))
        .collect();
    for (index, chunk) in tokens.chunks(32).enumerate() {
        let policy = client(&format!("base-{index}"), &chunk.join(" "));
        assert_eq!(admin.register(policy, now).await, Ok(Creation::Created));
    }

    let barrier = Barrier::new(2);
    let (created, put) = std::thread::scope(|scope| {
        let register = scope.spawn(|| {
            barrier.wait();
            runtime.block_on(admin.register(client("register", "extra:a"), now))
        });
        let put = scope.spawn(|| {
            barrier.wait();
            runtime.block_on(admin.put(client("put", "extra:b"), now))
        });
        (register.join().expect("register"), put.join().expect("put"))
    });
    let full = Unavailable::new("client_admin");
    let (winner, loser) = match (created, put) {
        (Ok(Creation::Created), Err(error)) if error == full => ("register", "put"),
        (Err(error), Ok(ClientPutOutcome::Created)) if error == full => ("put", "register"),
        other => panic!("exactly one writer must claim the last scope: {other:?}"),
    };
    assert_eq!(lookup.find(ClientId::parse(loser).unwrap()).await, Ok(None));
    assert_eq!(
        admin.register(client(winner, "extra:c"), now).await,
        Ok(Creation::Duplicate)
    );
    assert_eq!(
        admin.put(client(winner, "extra:c"), now).await,
        Ok(ClientPutOutcome::Updated)
    );
    assert_eq!(
        admin.put(client(winner, "extra:c extra:d"), now).await,
        Err(full)
    );

    let shared = client("shared", "scope:0");
    let shared_id = ClientId::parse("shared").unwrap();
    assert_eq!(
        admin.register(shared.clone(), now).await,
        Ok(Creation::Created)
    );
    assert_eq!(admin.put(client("shared", "extra:d"), now).await, Err(full));
    assert_eq!(lookup.find(shared_id.clone()).await, Ok(Some(shared)));
    assert_eq!(admin.delete(shared_id).await, Ok(Deletion::Deleted));
    // The registry already contains `scope:0`. Changing the case uses a new slot.
    assert_eq!(
        admin.register(client("retry", "Scope:0"), now).await,
        Err(full)
    );

    assert_eq!(
        admin.delete(ClientId::parse(winner).unwrap()).await,
        Ok(Deletion::Deleted)
    );
    assert_eq!(
        admin.put(client("retry", "Scope:0"), now).await,
        Ok(ClientPutOutcome::Created)
    );
}

/// Asserts the contract of [`ClientLookup`] and [`ClientAdmin`] against
/// `expected`.
///
/// This suite verifies that every expected client resolves with its full
/// registered policy, that unknown identifiers return `Ok(None)`, that dynamic
/// registration, duplicate refusal, keyset pagination, service-account policy
/// fields, atomic JWKS rotation, concurrent rotation races, deletion, and lazy
/// futures satisfy the port contracts.
///
/// # Security Invariant
///
/// Only public client identifiers, public keys, and registered policies appear
/// in failure output. A failure proves that an unknown client resolved, that a
/// registered client policy changed, or that concurrent key rotation corrupted
/// stored verification keys.
///
/// # Panics
///
/// Panics when either port reports an outage, when a registered client differs
/// from `expected`, or when any lookup, registration, JWKS rotation, or
/// lazy-future invariant fails.
pub async fn clients(
    lookup: &dyn ClientLookup,
    admin: &dyn ClientAdmin,
    expected: &[Client],
    now: Timestamp,
) {
    for client in expected {
        let registered_id = client
            .registered_id()
            .expect("expected registered client carries a ClientId")
            .clone();
        let found = require_send(lookup.find(registered_id))
            .await
            .expect("a lookup for a registered identifier answers without a fault");
        assert_eq!(
            found.as_ref(),
            Some(client),
            "the lookup returns the registered client with its full policy"
        );
    }

    let absent = absent_client(expected);
    for round in 0..ROUNDS {
        let candidate = ClientId::parse(&format!("{}-{round}", absent.as_str()))
            .expect("the derived identifier stays inside the accepted alphabet");
        let found = require_send(lookup.find(candidate))
            .await
            .expect("a lookup for an unknown identifier answers without a fault");
        assert!(
            found.is_none(),
            "an unregistered client identifier must resolve to None"
        );
    }

    // Dynamic registration, duplicate refusal, keyset pagination, and deletion.
    let dyn_a_id = ClientId::parse(&format!("{}-dyn-a", absent.as_str())).expect("valid client id");
    let dyn_b_id = ClientId::parse(&format!("{}-dyn-b", absent.as_str())).expect("valid client id");
    let dyn_a = Client::new(
        dyn_a_id.clone(),
        RegisteredRedirects::new(ClientType::Web, &["https://dyn-a.example.test/cb"])
            .expect("valid redirect"),
        Scope::parse("openid dyn:read").expect("valid scope"),
        Audience::parse_single("https://api.example.test").expect("valid audience"),
    );
    let dyn_b = Client::new(
        dyn_b_id.clone(),
        RegisteredRedirects::new(ClientType::Native, &["http://127.0.0.1:5999/cb"])
            .expect("valid redirect"),
        Scope::parse("openid dyn:write").expect("valid scope"),
        Audience::parse_single("https://api.example.test").expect("valid audience"),
    );

    assert_eq!(
        require_send(admin.register(dyn_a.clone(), now))
            .await
            .expect("registering a fresh client answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(admin.register(dyn_a.clone(), now))
            .await
            .expect("re-registering a duplicate client answers without a fault"),
        Creation::Duplicate
    );
    assert_eq!(
        require_send(admin.register(dyn_b.clone(), now))
            .await
            .expect("registering a second fresh client answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(lookup.find(dyn_a_id.clone()))
            .await
            .expect("find answers after register"),
        Some(dyn_a)
    );

    // Keyset pagination must walk strictly ascending identifiers without gaps.
    let mut seen: Vec<String> = Vec::new();
    let mut cursor: Option<ClientId> = None;
    loop {
        let page = require_send(admin.list(cursor.clone(), 1))
            .await
            .expect("list answers without a fault");
        if page.is_empty() {
            break;
        }
        assert_eq!(page.len(), 1, "limit=1 returns at most one client");
        let id = page[0]
            .registered_id()
            .expect("listed registered client carries a ClientId")
            .clone();
        if let Some(prev) = seen.last() {
            assert!(
                id.as_str() > prev.as_str(),
                "listed client identifiers must be strictly ascending"
            );
        }
        seen.push(id.as_str().to_owned());
        cursor = Some(id);
        assert!(
            seen.len() <= expected.len() + 16,
            "pagination must terminate"
        );
    }
    assert!(seen.iter().any(|id| id == dyn_a_id.as_str()));
    assert!(seen.iter().any(|id| id == dyn_b_id.as_str()));

    assert_eq!(
        require_send(admin.delete(dyn_a_id.clone()))
            .await
            .expect("deleting an existing client answers without a fault"),
        Deletion::Deleted
    );
    assert_eq!(
        require_send(admin.delete(dyn_a_id.clone()))
            .await
            .expect("deleting an absent client answers without a fault"),
        Deletion::Unknown
    );
    assert!(
        require_send(lookup.find(dyn_a_id))
            .await
            .expect("find answers after delete")
            .is_none()
    );
    assert_eq!(
        require_send(admin.delete(dyn_b_id))
            .await
            .expect("cleanup delete succeeds"),
        Deletion::Deleted
    );

    clients_services_and_jwks(lookup, admin, now).await;
    clients_put(lookup, admin, now).await;
    clients_nhi_governance_and_status(lookup, admin, now).await;
    client_admin_lazy_future(lookup, admin, &format!("{}-lazy", absent.as_str()), now).await;
}

/// Verifies atomic idempotent [`ClientAdmin::put`] creation, full replacement
/// across authentication methods and grant policies, sibling isolation, and
/// concurrent creation/update races.
async fn clients_put(lookup: &dyn ClientLookup, admin: &dyn ClientAdmin, now: Timestamp) {
    let runtime = Handle::current();
    let put_id = ClientId::parse("conformance-put-client").expect("valid put client id");
    let sibling_id = ClientId::parse("conformance-put-sibling").expect("valid sibling client id");
    let race_id = ClientId::parse("conformance-put-race").expect("valid race client id");

    let sibling = Client::new(
        sibling_id.clone(),
        RegisteredRedirects::new(ClientType::Web, &["https://sibling.example.test/cb"])
            .expect("valid redirect"),
        Scope::parse("openid sibling:read").expect("valid scope"),
        Audience::parse_single(AUDIENCE).expect("valid audience"),
    );
    assert_eq!(
        require_send(admin.register(sibling.clone(), now))
            .await
            .expect("registering sibling client succeeds"),
        Creation::Created
    );

    // 1. PUT creates a missing public interactive client.
    let v1_public = Client::new(
        put_id.clone(),
        RegisteredRedirects::new(ClientType::Web, &["https://put-v1.example.test/cb"])
            .expect("valid redirect"),
        Scope::parse("openid put:read").expect("valid scope"),
        Audience::parse_single(AUDIENCE).expect("valid audience"),
    );
    assert_eq!(
        require_send(admin.put(v1_public.clone(), now))
            .await
            .expect("put creating missing client answers without a fault"),
        ClientPutOutcome::Created
    );
    assert_eq!(
        require_send(lookup.find(put_id.clone()))
            .await
            .expect("find answers after put create"),
        Some(v1_public.clone())
    );

    // 2. Repeating identical PUT is idempotent and returns Updated with identical state.
    assert_eq!(
        require_send(admin.put(v1_public.clone(), now))
            .await
            .expect("idempotent repeat put answers without a fault"),
        ClientPutOutcome::Updated
    );
    assert_eq!(
        require_send(lookup.find(put_id.clone()))
            .await
            .expect("find answers after repeat put"),
        Some(v1_public)
    );

    // 3. Replace None -> SecretBasic with updated scopes, redirects, post-logout
    //    redirects, PAR, DPoP, introspect audiences, and access token lifetime override.
    let basic_secret = ClientSecretHash::from_secret_bytes(b"conformance-put-secret-basic-v2");
    let introspect_aud =
        Audience::parse(&["https://api.example.test", "https://metrics.example.test"])
            .expect("valid introspect audience");
    let mut v2_spec = ClientSpec::interactive(
        put_id.clone(),
        RegisteredRedirects::new(
            ClientType::Web,
            &[
                "https://put-v2.example.test/cb",
                "https://put-v2.example.test/cb-alt",
            ],
        )
        .expect("valid redirects"),
        Scope::parse("openid put:read put:write").expect("valid scope"),
        Audience::parse(&["https://api.example.test", "https://orders.example.test"])
            .expect("valid audience"),
    );
    v2_spec.auth = ClientAuth::SecretBasic(basic_secret);
    v2_spec.access_token_lifetime = Some(Lifetime::from_millis(120_000));
    v2_spec.require_pushed_authorization_requests = true;
    v2_spec.token_binding = TokenBindingPolicy::Dpop;
    v2_spec.introspect_audiences = Some(introspect_aud);
    v2_spec.post_logout_redirects = Some(
        RegisteredRedirects::new(ClientType::Web, &["https://put-v2.example.test/logout"])
            .expect("valid post-logout redirect"),
    );
    let v2_basic = Client::build(v2_spec).expect("valid SecretBasic client");

    assert_eq!(
        require_send(admin.put(v2_basic.clone(), now))
            .await
            .expect("put transitioning None -> SecretBasic answers without a fault"),
        ClientPutOutcome::Updated
    );
    assert_eq!(
        require_send(lookup.find(put_id.clone()))
            .await
            .expect("find answers after SecretBasic replacement"),
        Some(v2_basic),
        "put must atomically replace redirects, scopes, auth method, PAR, DPoP, and lifetimes"
    );

    // 4. Replace SecretBasic -> PrivateKeyJwt pure client_credentials service account.
    let put_jwks = ClientPublicKeySet::new(vec![
        es256_public_key("put-es256-v3", 0x81),
        ed25519_public_key("put-ed25519-v3", 0x82),
    ])
    .expect("valid put JWKS");
    let mut v3_spec = ClientSpec::service(
        put_id.clone(),
        Scope::parse("svc:sync").expect("valid scope"),
        Audience::parse_single("https://svc.example.test").expect("valid audience"),
        ClientAuth::PrivateKeyJwt(put_jwks),
    );
    v3_spec.token_binding = TokenBindingPolicy::Dpop;
    let v3_jwt = Client::build(v3_spec).expect("valid PrivateKeyJwt service client");

    assert_eq!(
        require_send(admin.put(v3_jwt.clone(), now))
            .await
            .expect("put transitioning SecretBasic -> PrivateKeyJwt answers without a fault"),
        ClientPutOutcome::Updated
    );
    assert_eq!(
        require_send(lookup.find(put_id.clone()))
            .await
            .expect("find answers after PrivateKeyJwt replacement"),
        Some(v3_jwt)
    );

    // 5. Replace PrivateKeyJwt -> None interactive native client with PAR/DPoP off.
    let v4_native = Client::new(
        put_id.clone(),
        RegisteredRedirects::new(ClientType::Native, &["http://127.0.0.1:7777/cb"])
            .expect("valid native loopback redirect"),
        Scope::parse("openid native:read").expect("valid scope"),
        Audience::parse_single(AUDIENCE).expect("valid audience"),
    );
    assert_eq!(
        require_send(admin.put(v4_native.clone(), now))
            .await
            .expect("put transitioning PrivateKeyJwt -> None answers without a fault"),
        ClientPutOutcome::Updated
    );
    assert_eq!(
        require_send(lookup.find(put_id.clone()))
            .await
            .expect("find answers after Native public replacement"),
        Some(v4_native)
    );

    // Sibling client must remain completely untouched.
    assert_eq!(
        require_send(lookup.find(sibling_id.clone()))
            .await
            .expect("find sibling answers without a fault"),
        Some(sibling),
        "put must never mutate sibling clients"
    );

    // 6. Six-caller concurrent Barrier race on PUT for a brand-new client:
    //    exactly 1 Created and 5 Updated, settling on one whole candidate.
    let candidates: Vec<Client> = (0..CALLERS)
        .map(|idx| {
            Client::new(
                race_id.clone(),
                RegisteredRedirects::new(
                    ClientType::Web,
                    &[&format!("https://race-{idx}.example.test/cb")],
                )
                .expect("valid race redirect"),
                Scope::parse(&format!("openid race:{idx}")).expect("valid race scope"),
                Audience::parse_single(AUDIENCE).expect("valid audience"),
            )
        })
        .collect();
    let barrier = Barrier::new(CALLERS);
    let mut created = 0_u32;
    let mut updated = 0_u32;
    std::thread::scope(|scope| {
        let mut threads = Vec::with_capacity(CALLERS);
        for candidate in &candidates {
            let runtime = &runtime;
            let barrier = &barrier;
            let payload = candidate.clone();
            threads.push(scope.spawn(move || {
                barrier.wait();
                runtime
                    .block_on(require_send(admin.put(payload, now)))
                    .expect("concurrent ClientAdmin::put answers without a fault")
            }));
        }
        for thread in threads {
            match thread.join().expect("client put race caller completes") {
                ClientPutOutcome::Created => created += 1,
                ClientPutOutcome::Updated => updated += 1,
                other => panic!("unexpected concurrent ClientAdmin::put outcome: {other:?}"),
            }
        }
    });
    assert_eq!(
        (created, updated),
        (1, CALLERS as u32 - 1),
        "exactly one concurrent caller must create a brand-new client and five must update it"
    );
    let settled = require_send(lookup.find(race_id.clone()))
        .await
        .expect("find after client put race succeeds")
        .expect("race client exists");
    assert!(
        candidates.iter().any(|candidate| candidate == &settled),
        "settled client must equal one complete candidate written during the race"
    );

    for id in [put_id, sibling_id, race_id] {
        assert_eq!(
            require_send(admin.delete(id))
                .await
                .expect("cleanup delete answers without a fault"),
            Deletion::Deleted
        );
    }
}

/// Verifies service-account registration, policy field round-trips, and atomic
/// `update_client_jwks` behavior across [`ClientLookup`] and [`ClientAdmin`].
async fn clients_services_and_jwks(
    lookup: &dyn ClientLookup,
    admin: &dyn ClientAdmin,
    now: Timestamp,
) {
    let runtime = Handle::current();
    let svc_id = ClientId::parse("conformance-svc-jwt").expect("valid service client id");
    let absent_id = ClientId::parse("conformance-svc-absent").expect("valid absent client id");
    let public_id = ClientId::parse("conformance-svc-public").expect("valid public client id");
    let basic_id = ClientId::parse("conformance-svc-basic").expect("valid basic client id");

    let initial_jwks = ClientPublicKeySet::new(vec![
        es256_public_key("svc-es256-v1", 0x51),
        ed25519_public_key("svc-ed25519-v1", 0x52),
    ])
    .expect("valid initial client JWKS");
    let rotated_jwks = ClientPublicKeySet::new(vec![
        es256_public_key("svc-es256-v2", 0x53),
        ed25519_public_key("svc-ed25519-v2", 0x54),
    ])
    .expect("valid rotated client JWKS");

    let service_scopes = Scope::parse("service:read service:write").expect("valid scope");
    let service_audience =
        Audience::parse(&["https://billing.example.test"]).expect("valid audience");
    let introspect_audience = Audience::parse(&[
        "https://billing.example.test",
        "https://orders.example.test",
    ])
    .expect("valid introspection audience");

    let mut service_spec = ClientSpec::service(
        svc_id.clone(),
        service_scopes,
        service_audience,
        ClientAuth::PrivateKeyJwt(initial_jwks.clone()),
    );
    service_spec.require_pushed_authorization_requests = true;
    service_spec.token_binding = TokenBindingPolicy::Dpop;
    service_spec.introspect_audiences = Some(introspect_audience.clone());
    let service_client = Client::build(service_spec).expect("valid confidential service client");

    assert!(
        service_client.redirects().is_none(),
        "pure client_credentials service accounts carry no redirect URIs"
    );
    assert_eq!(
        service_client.allowed_grants(),
        AllowedGrants::client_credentials_only(),
        "service account authorizes client_credentials only"
    );

    // 1. Register service account, refuse duplicate, and verify find and list round-trip.
    assert_eq!(
        require_send(admin.register(service_client.clone(), now))
            .await
            .expect("registering service account answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(admin.register(service_client.clone(), now))
            .await
            .expect("registering duplicate service account answers without a fault"),
        Creation::Duplicate
    );

    let found = require_send(lookup.find(svc_id.clone()))
        .await
        .expect("find answers without a fault")
        .expect("registered service account must resolve");
    assert_eq!(
        found, service_client,
        "find must round-trip every service-account policy field"
    );
    assert_eq!(found.auth(), &ClientAuth::PrivateKeyJwt(initial_jwks));
    assert_eq!(
        found.allowed_grants(),
        AllowedGrants::client_credentials_only()
    );
    assert!(found.redirects().is_none());
    assert!(found.requires_pushed_authorization_requests());
    assert!(found.requires_dpop_bound_access_tokens());
    assert_eq!(found.introspect_audiences(), Some(&introspect_audience));
    assert!(!found.issues_refresh_tokens());

    let mut cursor: Option<ClientId> = None;
    let mut listed_match: Option<Client> = None;
    let mut pages = 0_usize;
    loop {
        let page = require_send(admin.list(cursor.clone(), 1))
            .await
            .expect("bounded list answers without a fault");
        if page.is_empty() {
            break;
        }
        assert_eq!(page.len(), 1, "limit=1 returns at most one client");
        let item = page.into_iter().next().expect("non-empty page");
        let item_id = item
            .registered_id()
            .expect("listed registered client carries a ClientId")
            .clone();
        if item_id == svc_id {
            listed_match = Some(item);
        }
        cursor = Some(item_id);
        pages += 1;
        assert!(pages <= 512, "bounded pagination must terminate");
    }
    assert_eq!(
        listed_match,
        Some(service_client.clone()),
        "bounded list must round-trip every service-account field"
    );

    // 2. update_client_jwks rotates private_key_jwt keys and rejects absent or non-JWT clients.
    assert_eq!(
        require_send(admin.update_client_jwks(svc_id.clone(), rotated_jwks.clone()))
            .await
            .expect("rotating JWKS on private_key_jwt client answers without a fault"),
        JwksUpdateOutcome::Updated
    );
    let after_rotate = require_send(lookup.find(svc_id.clone()))
        .await
        .expect("find answers after JWKS rotation")
        .expect("service client remains present after JWKS rotation");
    assert_eq!(
        after_rotate,
        service_client
            .replace_jwks(rotated_jwks.clone())
            .expect("private_key_jwt client accepts replacement JWKS"),
        "update_client_jwks must replace only the public key set and preserve every other field"
    );

    assert_eq!(
        require_send(admin.update_client_jwks(absent_id, rotated_jwks.clone()))
            .await
            .expect("updating absent client answers without a fault"),
        JwksUpdateOutcome::Unknown,
        "update_client_jwks must return Unknown for an absent client"
    );

    let public_client = Client::new(
        public_id.clone(),
        RegisteredRedirects::new(ClientType::Web, &["https://public.example.test/cb"])
            .expect("valid redirect"),
        Scope::parse(SCOPE).expect("valid scope"),
        Audience::parse_single(AUDIENCE).expect("valid audience"),
    );
    let basic_secret = ClientSecretHash::from_secret_bytes(b"conformance-basic-secret-bytes");
    let mut basic_spec = ClientSpec::interactive(
        basic_id.clone(),
        RegisteredRedirects::new(ClientType::Web, &["https://basic.example.test/cb"])
            .expect("valid redirect"),
        Scope::parse(SCOPE).expect("valid scope"),
        Audience::parse_single(AUDIENCE).expect("valid audience"),
    );
    basic_spec.auth = ClientAuth::SecretBasic(basic_secret);
    let basic_client = Client::build(basic_spec).expect("valid SecretBasic client");

    assert_eq!(
        require_send(admin.register(public_client.clone(), now))
            .await
            .expect("registering public client succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(admin.register(basic_client.clone(), now))
            .await
            .expect("registering SecretBasic client succeeds"),
        Creation::Created
    );

    assert_eq!(
        require_send(admin.update_client_jwks(public_id.clone(), rotated_jwks.clone()))
            .await
            .expect("updating public client answers without a fault"),
        JwksUpdateOutcome::NotPrivateKeyJwt,
        "update_client_jwks must refuse ClientAuth::None clients"
    );
    assert_eq!(
        require_send(lookup.find(public_id.clone()))
            .await
            .expect("find answers after refused public JWKS update"),
        Some(public_client),
        "refused update_client_jwks must not modify a public client"
    );

    assert_eq!(
        require_send(admin.update_client_jwks(basic_id.clone(), rotated_jwks.clone()))
            .await
            .expect("updating SecretBasic client answers without a fault"),
        JwksUpdateOutcome::NotPrivateKeyJwt,
        "update_client_jwks must refuse ClientAuth::SecretBasic clients"
    );
    assert_eq!(
        require_send(lookup.find(basic_id.clone()))
            .await
            .expect("find answers after refused SecretBasic JWKS update"),
        Some(basic_client),
        "refused update_client_jwks must not modify a SecretBasic client"
    );

    // 3. Six-caller concurrent Barrier updates and reads never corrupt stored JWKS.
    let mut candidate_sets: Vec<ClientPublicKeySet> = Vec::with_capacity(CALLERS + 1);
    candidate_sets.push(rotated_jwks);
    for idx in 0..CALLERS {
        let scalar = 0x60_u8 + idx as u8;
        let seed = 0x70_u8 + idx as u8;
        let key_set = ClientPublicKeySet::new(vec![
            es256_public_key(&format!("svc-race-es-{idx}"), scalar),
            ed25519_public_key(&format!("svc-race-ed-{idx}"), seed),
        ])
        .expect("valid race JWKS");
        candidate_sets.push(key_set);
    }

    for round in 0..4_u32 {
        let barrier = Barrier::new(CALLERS);
        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for caller in 0..CALLERS {
                let runtime = &runtime;
                let barrier = &barrier;
                let valid = &candidate_sets;
                let target_id = svc_id.clone();
                let next_jwks = valid[1 + ((caller + round as usize) % CALLERS)].clone();
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    let updated = runtime
                        .block_on(require_send(
                            admin.update_client_jwks(target_id.clone(), next_jwks),
                        ))
                        .expect("concurrent update_client_jwks answers without a fault");
                    assert_eq!(
                        updated,
                        JwksUpdateOutcome::Updated,
                        "concurrent JWKS rotation on a private_key_jwt client must succeed"
                    );
                    let snapshot = runtime
                        .block_on(require_send(lookup.find(target_id)))
                        .expect("concurrent find answers without a fault")
                        .expect("client must remain visible during concurrent JWKS rotation");
                    match snapshot.auth() {
                        ClientAuth::PrivateKeyJwt(observed) => {
                            assert!(
                                valid.iter().any(|candidate| candidate == observed),
                                "concurrent find must observe a whole, uncorrupted candidate JWKS"
                            );
                        }
                        other => panic!("unexpected auth variant during JWKS rotation: {other:?}"),
                    }
                }));
            }
            for thread in threads {
                thread.join().expect("JWKS contention caller completes");
            }
        });
        let settled = require_send(lookup.find(svc_id.clone()))
            .await
            .expect("post-race find answers without a fault")
            .expect("service client exists after concurrent JWKS race");
        match settled.auth() {
            ClientAuth::PrivateKeyJwt(observed) => {
                assert!(
                    candidate_sets[1..]
                        .iter()
                        .any(|candidate| candidate == observed),
                    "settled JWKS must equal one of the concurrently written key sets"
                );
            }
            other => panic!("unexpected settled auth variant: {other:?}"),
        }
    }

    // 4. Clean up test clients.
    for id in [svc_id, public_id, basic_id] {
        assert_eq!(
            require_send(admin.delete(id))
                .await
                .expect("cleanup delete answers without a fault"),
            Deletion::Deleted
        );
    }
}

/// Verifies non-human workload governance fields, mTLS and federated client
/// authentication variants, per-JWK validity windows, and atomic
/// [`ClientAdmin::set_status`] transitions.
async fn clients_nhi_governance_and_status(
    lookup: &dyn ClientLookup,
    admin: &dyn ClientAdmin,
    now: Timestamp,
) {
    let mtls_id = ClientId::parse("conformance-nhi-mtls").expect("valid mTLS client id");
    let self_signed_id =
        ClientId::parse("conformance-nhi-self-signed").expect("valid self-signed client id");
    let federated_id =
        ClientId::parse("conformance-nhi-federated").expect("valid federated client id");
    let timed_jwk_id =
        ClientId::parse("conformance-nhi-timed-jwk").expect("valid timed-JWK client id");
    let absent_id = ClientId::parse("conformance-nhi-absent").expect("valid absent client id");

    let trusted_issuer = TrustedIssuerId::parse("k8s-prod").expect("valid trusted issuer id");
    let delegation = DelegationPolicy::new(
        true,
        vec![trusted_issuer.clone()],
        3,
        Some(Lifetime::from_millis(60_000)),
        Some(Audience::parse(&["https://downstream.example.test"]).expect("valid audience")),
    )
    .expect("valid delegation policy");
    let governance = WorkloadGovernance::new(Some(Lifetime::from_millis(90_000)), Some(120))
        .expect("valid workload governance");
    let lifecycle = ClientLifecycle::new(
        ClientStatus::Active,
        Some(at(now, 86_400_000)),
        Some(OwnerContact::parse("platform-oncall@example.test").expect("valid owner contact")),
    );

    // 1. mTLS client with PKI SPIFFE SAN URI, cert-bound access tokens,
    //    delegation policy, lifecycle, and workload governance.
    let mut mtls_spec = ClientSpec::service(
        mtls_id.clone(),
        Scope::parse("workloads:read workloads:write").expect("valid scope"),
        Audience::parse(&[
            "https://api.example.test",
            "https://downstream.example.test",
        ])
        .expect("valid audience"),
        ClientAuth::TlsClientAuth(
            TlsClientAuthSubject::san_uri("spiffe://cluster.local/ns/prod/sa/api")
                .expect("valid SPIFFE SAN URI"),
        ),
    );
    mtls_spec.allowed_grants = AllowedGrants::from_grants(&[
        ClientGrant::ClientCredentials,
        ClientGrant::TokenExchange,
        ClientGrant::JwtBearer,
    ])
    .expect("valid grants");
    mtls_spec.token_binding = TokenBindingPolicy::MtlsCertificate;
    mtls_spec.lifecycle = lifecycle;
    mtls_spec.workload_governance = governance;
    mtls_spec.delegation_policy = Some(delegation);
    let mtls_client = Client::build(mtls_spec).expect("valid mTLS workload client");

    assert_eq!(
        require_send(admin.register(mtls_client.clone(), now))
            .await
            .expect("registering mTLS workload client answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(lookup.find(mtls_id.clone()))
            .await
            .expect("find answers without a fault"),
        Some(mtls_client.clone()),
        "find must preserve lifecycle, workload governance, delegation policy, and mTLS auth"
    );

    // Atomic set_status: Active -> Suspended -> Active, and Unknown for absent.
    assert_eq!(
        require_send(admin.set_status(absent_id, ClientStatus::Suspended, now))
            .await
            .expect("set_status on absent client answers without a fault"),
        StatusUpdateOutcome::Unknown,
        "set_status on an absent client must return StatusUpdateOutcome::Unknown"
    );
    assert_eq!(
        require_send(admin.set_status(mtls_id.clone(), ClientStatus::Suspended, now))
            .await
            .expect("suspending active client answers without a fault"),
        StatusUpdateOutcome::Updated
    );
    assert_eq!(
        require_send(lookup.find(mtls_id.clone()))
            .await
            .expect("find after suspend answers without a fault"),
        Some(mtls_client.with_status(ClientStatus::Suspended)),
        "set_status must flip status while preserving every other registered client field"
    );
    assert_eq!(
        require_send(admin.set_status(mtls_id.clone(), ClientStatus::Active, now))
            .await
            .expect("reactivating suspended client answers without a fault"),
        StatusUpdateOutcome::Updated
    );
    assert_eq!(
        require_send(lookup.find(mtls_id.clone()))
            .await
            .expect("find after reactivate answers without a fault"),
        Some(mtls_client)
    );

    // 2. Self-signed mTLS client with pinned certificate thumbprints.
    let thumbprints = ClientCertThumbprintSet::new(vec![
        CertThumbprint::from_bytes([0x11; 32]),
        CertThumbprint::from_bytes([0x22; 32]),
    ])
    .expect("valid thumbprint set");
    let mut self_signed_spec = ClientSpec::service(
        self_signed_id.clone(),
        Scope::parse("mesh:call").expect("valid scope"),
        Audience::parse_single("https://mesh.example.test").expect("valid audience"),
        ClientAuth::SelfSignedTlsClientAuth(thumbprints),
    );
    self_signed_spec.token_binding = TokenBindingPolicy::MtlsCertificate;
    let self_signed_client =
        Client::build(self_signed_spec).expect("valid self-signed mTLS client");
    assert_eq!(
        require_send(admin.register(self_signed_client.clone(), now))
            .await
            .expect("registering self-signed mTLS client succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(lookup.find(self_signed_id.clone()))
            .await
            .expect("find for self-signed mTLS client succeeds"),
        Some(self_signed_client)
    );

    // 3. Secretless federated JWT workload client.
    let binding = FederatedWorkloadBinding::new(
        trusted_issuer,
        SubjectMatchRule::prefix("system:serviceaccount:prod:").expect("valid subject prefix"),
    );
    let mut federated_spec = ClientSpec::service(
        federated_id.clone(),
        Scope::parse("ci:deploy").expect("valid scope"),
        Audience::parse_single("https://deploy.example.test").expect("valid audience"),
        ClientAuth::FederatedJwt(binding),
    );
    federated_spec.allowed_grants = AllowedGrants::jwt_bearer_only();
    let federated_client = Client::build(federated_spec).expect("valid federated workload client");
    assert_eq!(
        require_send(admin.register(federated_client.clone(), now))
            .await
            .expect("registering federated workload client succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(lookup.find(federated_id.clone()))
            .await
            .expect("find for federated workload client succeeds"),
        Some(federated_client)
    );

    // 4. private_key_jwt client carrying per-JWK validity window (nbf/exp).
    let timed_key = es256_public_key("timed-es256-v1", 0x91)
        .with_validity(Some(now), Some(at(now, 3_600_000)))
        .expect("valid JWK validity window");
    let timed_jwks = ClientPublicKeySet::new(vec![timed_key]).expect("valid timed JWKS");
    let timed_client = Client::build(ClientSpec::service(
        timed_jwk_id.clone(),
        Scope::parse("timed:read").expect("valid scope"),
        Audience::parse_single("https://timed.example.test").expect("valid audience"),
        ClientAuth::PrivateKeyJwt(timed_jwks),
    ))
    .expect("valid timed-JWK client");
    assert_eq!(
        require_send(admin.register(timed_client.clone(), now))
            .await
            .expect("registering timed-JWK client succeeds"),
        Creation::Created
    );
    assert_eq!(
        require_send(lookup.find(timed_jwk_id.clone()))
            .await
            .expect("find for timed-JWK client succeeds"),
        Some(timed_client),
        "find must preserve per-JWK valid_from and valid_until timestamps"
    );

    for id in [mtls_id, self_signed_id, federated_id, timed_jwk_id] {
        assert_eq!(
            require_send(admin.delete(id))
                .await
                .expect("cleanup delete answers without a fault"),
            Deletion::Deleted
        );
    }
}

/// Returns a client identifier that no registered client carries.
fn absent_client(registered: &[Client]) -> ClientId {
    ABSENT_CLIENTS
        .iter()
        .filter_map(|candidate| ClientId::parse(candidate).ok())
        .find(|candidate| {
            registered
                .iter()
                .all(|client| client.registered_id() != Some(candidate))
        })
        .expect("the suite requires one identifier that no registered client carries")
}
