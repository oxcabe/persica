//! Conformance suite for [`TrustedIssuers`] and [`TrustedIssuerAdmin`].

use std::sync::Barrier;

use carozo::{
    Creation, Deletion, ExternalAlgorithm, ExternalIssuerUrl, ExternalKeyMaterial, ExternalKeySet,
    ExternalKeySource, ExternalPublicKey, ExternalReplayPolicy, HttpsEndpointUrl, KeyId, Lifetime,
    PublicKeyMaterial, Scope, SubjectMatchRule, Timestamp, TrustedIssuer, TrustedIssuerAdmin,
    TrustedIssuerId, TrustedIssuerPutOutcome, TrustedIssuerSpec, TrustedIssuers,
};
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey};
use tokio::runtime::Handle;

use super::helpers::{CALLERS, at, require_send};
use super::lazy::trusted_issuers_lazy_future;

/// Asserts the contract of [`TrustedIssuers`] and [`TrustedIssuerAdmin`].
///
/// This suite verifies exact lookup by identifier and issuer URL, atomic
/// registration refusing duplicate identifiers and duplicate issuer URLs,
/// full field round-trip across remote JWKS and pinned static keys, idempotent
/// `put` replacement and issuer URL conflict detection, bounded keyset
/// pagination in strictly ascending identifier order, deletion and idempotent
/// second deletion, six-caller concurrent registration races, and lazy-future
/// deferral.
///
/// # Security Invariant
///
/// Only public issuer identifiers, public keys, and federation policy fields
/// appear in failure output. A failure proves that duplicate issuer URLs
/// overwrote an existing trust root, that policy fields changed during storage,
/// or that concurrent registration accepted more than one writer.
///
/// # Panics
///
/// Panics when either port reports an unexpected fault or violates any
/// uniqueness, pagination, concurrency, or lazy-future invariant.
pub async fn trusted_issuers(
    lookup: &dyn TrustedIssuers,
    admin: &dyn TrustedIssuerAdmin,
    now: Timestamp,
) {
    let runtime = Handle::current();

    let id_a = TrustedIssuerId::parse("conformance-issuer-a").expect("valid issuer id");
    let id_b = TrustedIssuerId::parse("conformance-issuer-b").expect("valid issuer id");
    let id_c = TrustedIssuerId::parse("conformance-issuer-c").expect("valid issuer id");
    let absent_id = TrustedIssuerId::parse("conformance-issuer-absent").expect("valid issuer id");
    let absent_url =
        ExternalIssuerUrl::parse("https://absent.issuer.example.test").expect("valid issuer URL");

    assert_eq!(
        require_send(lookup.find_by_id(absent_id.clone()))
            .await
            .expect("find_by_id for absent issuer answers without a fault"),
        None,
        "an unregistered trusted issuer identifier must resolve to None"
    );
    assert_eq!(
        require_send(lookup.find_by_issuer(absent_url))
            .await
            .expect("find_by_issuer for absent URL answers without a fault"),
        None,
        "an unregistered trusted issuer URL must resolve to None"
    );

    // 1. Register a remote JWKS issuer and verify duplicate ID and duplicate URL refusal.
    let issuer_a = build_jwks_issuer(
        id_a.clone(),
        "https://k8s-a.issuer.example.test",
        "https://k8s-a.issuer.example.test/openid/v1/jwks",
        true,
    );
    let duplicate_url_issuer = build_jwks_issuer(
        id_b.clone(),
        "https://k8s-a.issuer.example.test",
        "https://k8s-b.issuer.example.test/jwks",
        true,
    );

    assert_eq!(
        require_send(admin.register(issuer_a.clone(), now))
            .await
            .expect("registering fresh trusted issuer answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(admin.register(issuer_a.clone(), now))
            .await
            .expect("re-registering duplicate identifier answers without a fault"),
        Creation::Duplicate,
        "duplicate trusted issuer identifier must return Creation::Duplicate"
    );
    assert_eq!(
        require_send(admin.register(duplicate_url_issuer, now))
            .await
            .expect("registering duplicate issuer URL answers without a fault"),
        Creation::Duplicate,
        "duplicate trusted issuer URL must return Creation::Duplicate"
    );

    assert_eq!(
        require_send(lookup.find_by_id(id_a.clone()))
            .await
            .expect("find_by_id answers without a fault"),
        Some(issuer_a.clone()),
        "find_by_id must round-trip every JWKS trusted issuer field"
    );
    assert_eq!(
        require_send(lookup.find_by_issuer(issuer_a.issuer_url().clone()))
            .await
            .expect("find_by_issuer answers without a fault"),
        Some(issuer_a.clone()),
        "find_by_issuer must round-trip every JWKS trusted issuer field"
    );

    // 2. Register a static-key issuer covering multiple algorithms, replay
    //    policies, subject rules, validity windows, and disabled status.
    let issuer_b = build_static_issuer(id_b.clone(), "https://static-b.issuer.example.test", now);
    assert_eq!(
        require_send(admin.register(issuer_b.clone(), now))
            .await
            .expect("registering static-key issuer answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(lookup.find_by_id(id_b.clone()))
            .await
            .expect("find_by_id for static issuer answers without a fault"),
        Some(issuer_b.clone()),
        "find_by_id must preserve static keys, algorithms, rules, and enabled=false"
    );
    assert_eq!(
        require_send(lookup.find_by_issuer(issuer_b.issuer_url().clone()))
            .await
            .expect("find_by_issuer for static issuer answers without a fault"),
        Some(issuer_b.clone())
    );

    // 3. Idempotent put: create new, replace existing, and reject URL conflict.
    let issuer_c_v1 = build_jwks_issuer(
        id_c.clone(),
        "https://oidc-c.issuer.example.test",
        "https://oidc-c.issuer.example.test/.well-known/jwks.json",
        true,
    );
    assert_eq!(
        require_send(admin.put(issuer_c_v1.clone(), now))
            .await
            .expect("put creating absent issuer answers without a fault"),
        TrustedIssuerPutOutcome::Created
    );
    assert_eq!(
        require_send(admin.put(issuer_c_v1.clone(), now))
            .await
            .expect("idempotent repeat put answers without a fault"),
        TrustedIssuerPutOutcome::Updated
    );

    let issuer_c_v2 = build_jwks_issuer(
        id_c.clone(),
        "https://oidc-c-v2.issuer.example.test",
        "https://oidc-c-v2.issuer.example.test/jwks",
        false,
    );
    assert_eq!(
        require_send(admin.put(issuer_c_v2.clone(), now))
            .await
            .expect("put replacing issuer URL and enabled flag answers without a fault"),
        TrustedIssuerPutOutcome::Updated
    );
    assert_eq!(
        require_send(lookup.find_by_issuer(issuer_c_v1.issuer_url().clone()))
            .await
            .expect("find_by_issuer for superseded URL answers without a fault"),
        None,
        "replacing an issuer URL must remove the superseded URL index"
    );
    assert_eq!(
        require_send(lookup.find_by_issuer(issuer_c_v2.issuer_url().clone()))
            .await
            .expect("find_by_issuer for updated URL answers without a fault"),
        Some(issuer_c_v2.clone())
    );

    // Trying to point id_c at issuer_a's URL must fail with IssuerUrlConflict
    // without modifying either record.
    let conflicting_c = build_jwks_issuer(
        id_c.clone(),
        issuer_a.issuer_url().as_str(),
        "https://conflict.issuer.example.test/jwks",
        true,
    );
    assert_eq!(
        require_send(admin.put(conflicting_c, now))
            .await
            .expect("put with conflicting issuer URL answers without a fault"),
        TrustedIssuerPutOutcome::IssuerUrlConflict,
        "put must refuse reassigning an issuer URL owned by another policy"
    );
    assert_eq!(
        require_send(lookup.find_by_id(id_c.clone()))
            .await
            .expect("find_by_id after URL conflict answers without a fault"),
        Some(issuer_c_v2.clone()),
        "IssuerUrlConflict must leave the target policy unchanged"
    );
    assert_eq!(
        require_send(lookup.find_by_id(id_a.clone()))
            .await
            .expect("find_by_id for owning policy answers without a fault"),
        Some(issuer_a.clone()),
        "IssuerUrlConflict must leave the owning policy unchanged"
    );

    // 4. Keyset pagination walks strictly ascending identifiers without gaps.
    let mut seen: Vec<String> = Vec::new();
    let mut cursor: Option<TrustedIssuerId> = None;
    loop {
        let page = require_send(admin.list(cursor.clone(), 1))
            .await
            .expect("list answers without a fault");
        if page.is_empty() {
            break;
        }
        assert_eq!(page.len(), 1, "limit=1 must return at most one issuer");
        let id = page[0].id().clone();
        if let Some(prev) = seen.last() {
            assert!(
                id.as_str() > prev.as_str(),
                "listed trusted issuer identifiers must be strictly ascending"
            );
        }
        seen.push(id.as_str().to_owned());
        cursor = Some(id);
        assert!(seen.len() <= 512, "bounded pagination must terminate");
    }
    assert!(seen.iter().any(|id| id == id_a.as_str()));
    assert!(seen.iter().any(|id| id == id_b.as_str()));
    assert!(seen.iter().any(|id| id == id_c.as_str()));

    // 5. Six-caller concurrent barrier race on register: 1 Created, 5 Duplicate.
    let race_id = TrustedIssuerId::parse("conformance-issuer-race").expect("valid race issuer id");
    let race_issuer = build_jwks_issuer(
        race_id.clone(),
        "https://race.issuer.example.test",
        "https://race.issuer.example.test/jwks",
        true,
    );
    let barrier = Barrier::new(CALLERS);
    let mut created = 0_u32;
    let mut duplicate = 0_u32;
    std::thread::scope(|scope| {
        let mut threads = Vec::with_capacity(CALLERS);
        for _ in 0..CALLERS {
            let runtime = &runtime;
            let barrier = &barrier;
            let candidate = race_issuer.clone();
            threads.push(scope.spawn(move || {
                barrier.wait();
                runtime
                    .block_on(require_send(admin.register(candidate, now)))
                    .expect("concurrent TrustedIssuerAdmin::register answers without a fault")
            }));
        }
        for thread in threads {
            match thread.join().expect("trusted issuer race caller completes") {
                Creation::Created => created += 1,
                Creation::Duplicate => duplicate += 1,
                other => {
                    panic!("unexpected concurrent TrustedIssuerAdmin::register outcome: {other:?}")
                }
            }
        }
    });
    assert_eq!(
        (created, duplicate),
        (1, CALLERS as u32 - 1),
        "exactly one concurrent caller must create a trusted issuer and five must observe Duplicate"
    );

    // 6. Deletion and idempotent second deletion.
    for id in [id_a, id_b, id_c, race_id] {
        assert_eq!(
            require_send(admin.delete(id.clone()))
                .await
                .expect("deleting registered trusted issuer answers without a fault"),
            Deletion::Deleted
        );
        assert_eq!(
            require_send(admin.delete(id.clone()))
                .await
                .expect("deleting absent trusted issuer answers without a fault"),
            Deletion::Unknown
        );
        assert_eq!(
            require_send(lookup.find_by_id(id))
                .await
                .expect("find_by_id after delete answers without a fault"),
            None
        );
    }

    trusted_issuers_lazy_future(lookup, admin, "conformance-issuer-lazy", now).await;
}

/// Builds a remote-JWKS [`TrustedIssuer`] fixture.
fn build_jwks_issuer(
    id: TrustedIssuerId,
    issuer_url: &str,
    jwks_uri: &str,
    enabled: bool,
) -> TrustedIssuer {
    TrustedIssuer::build(TrustedIssuerSpec {
        id,
        issuer_url: ExternalIssuerUrl::parse(issuer_url).expect("valid external issuer URL"),
        key_source: ExternalKeySource::JwksUri(
            HttpsEndpointUrl::parse(jwks_uri).expect("valid JWKS URI"),
        ),
        allowed_algorithms: vec![
            ExternalAlgorithm::Rs256,
            ExternalAlgorithm::Ps256,
            ExternalAlgorithm::Es256,
        ],
        accepted_audiences: vec![String::from("https://sts.example.test")],
        allowed_grants: carozo::ExternalAllowedGrants::both(),
        allowed_scopes: Scope::parse("workloads:read workloads:write").expect("valid scope"),
        subject_rules: vec![
            SubjectMatchRule::prefix("system:serviceaccount:prod:").expect("valid prefix rule"),
            SubjectMatchRule::exact("spiffe://cluster.local/ns/prod/sa/api")
                .expect("valid exact rule"),
        ],
        replay_policy: ExternalReplayPolicy::RequireUniqueJti,
        max_token_age: Lifetime::from_millis(300_000),
        enabled,
    })
    .expect("valid JWKS trusted issuer fixture")
}

/// Builds a static-key [`TrustedIssuer`] fixture with validity windows and
/// `enabled == false`.
fn build_static_issuer(id: TrustedIssuerId, issuer_url: &str, now: Timestamp) -> TrustedIssuer {
    let es_key = Es256SigningKey::from_scalar([0x31; 32]).expect("valid P-256 scalar");
    let (x, y) = es_key.public_key().coordinates();
    let es_material = PublicKeyMaterial::p256(x, y).expect("valid P-256 material");
    let ed_key = Ed25519SigningKey::from_seed([0x32; 32]);
    let ed_material =
        PublicKeyMaterial::ed25519(ed_key.public_key().as_bytes()).expect("valid Ed25519 material");

    let keys = ExternalKeySet::new(vec![
        ExternalPublicKey::new(
            Some(KeyId::parse("ext-es256-1").expect("valid kid")),
            Some(ExternalAlgorithm::Es256),
            ExternalKeyMaterial::Native(es_material),
            Some(now),
            Some(at(now, 3_600_000)),
        )
        .expect("valid external ES256 key"),
        ExternalPublicKey::new(
            Some(KeyId::parse("ext-ed25519-1").expect("valid kid")),
            Some(ExternalAlgorithm::Ed25519),
            ExternalKeyMaterial::Native(ed_material),
            None,
            None,
        )
        .expect("valid external Ed25519 key"),
    ])
    .expect("valid static external key set");

    TrustedIssuer::build(TrustedIssuerSpec {
        id,
        issuer_url: ExternalIssuerUrl::parse(issuer_url).expect("valid external issuer URL"),
        key_source: ExternalKeySource::StaticKeys(keys),
        allowed_algorithms: vec![ExternalAlgorithm::Es256, ExternalAlgorithm::Ed25519],
        accepted_audiences: Vec::new(),
        allowed_grants: carozo::ExternalAllowedGrants::jwt_bearer_only(),
        allowed_scopes: Scope::parse("ci:deploy").expect("valid scope"),
        subject_rules: vec![SubjectMatchRule::any()],
        replay_policy: ExternalReplayPolicy::SingleUseTokenDigest,
        max_token_age: Lifetime::from_millis(600_000),
        enabled: false,
    })
    .expect("valid static trusted issuer fixture")
}
