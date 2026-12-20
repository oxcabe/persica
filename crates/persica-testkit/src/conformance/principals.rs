//! Conformance suite for principal directory, credential, TOTP, and passkey ports.

use std::sync::Barrier;

use carozo::{
    Creation, CredentialStore, CredentialVerifier, DIGEST_LENGTH, Deletion, PasskeyCredential,
    PasskeyCredentialId, PasskeyPublicKey, PasskeyStore, Principal, PrincipalAdmin, PrincipalId,
    PrincipalLookup, PrincipalName, PrincipalProfile, PrincipalPutOutcome, RecoveryCodeHash,
    RecoveryCodeOutcome, SignCountOutcome, Timestamp, TotpFactor, TotpFactorSummary, TotpHash,
    TotpSecret, TotpStepOutcome, TotpStore, TotpStoreOutcome,
};
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey};
use tokio::runtime::Handle;

use super::helpers::{CALLERS, ROUNDS, at, require_send};
use super::lazy::principals_lazy_future;

/// Candidate names and identifiers for principals that no directory holds.
const ABSENT_PRINCIPALS: [&str; 2] = ["conformance-absent", "conformance-missing"];

/// Asserts the contract of [`PrincipalLookup`], [`CredentialStore`],
/// [`TotpStore`], [`PasskeyStore`], and [`PrincipalAdmin`] against `expected`.
///
/// This suite verifies exact byte-for-byte name resolution, refusal of case
/// variants, exact verifier retrieval, `Ok(None)` answers for unknown names and
/// identifiers, dynamic registration and pagination, TOTP enrollment,
/// non-secret `totp_summary` inspection, monotonic TOTP step advancement,
/// single-use recovery codes, WebAuthn passkeys and monotonic signature
/// counters, cascading principal deletion, and lazy-future behavior across all
/// mutating principal ports.
///
/// # Security Invariant
///
/// This function compares verifiers through [`CredentialVerifier::expose`] and
/// prints no verifier, TOTP secret, or recovery-code digest on failure, so
/// credential material never appears in test output.
///
/// # Panics
///
/// Panics when any port reports an outage, when a registered principal or
/// verifier disagrees with `expected`, or when any lookup, MFA, passkey,
/// cascading deletion, or lazy-future invariant fails.
pub async fn principals(
    lookup: &dyn PrincipalLookup,
    credentials: &dyn CredentialStore,
    totp: &dyn TotpStore,
    passkeys: &dyn PasskeyStore,
    admin: &dyn PrincipalAdmin,
    expected: &[(Principal, CredentialVerifier)],
    now: Timestamp,
) {
    for (principal, verifier) in expected {
        let found = require_send(lookup.resolve(principal.name().clone()))
            .await
            .expect("a lookup for a registered name answers without a fault");
        assert_eq!(
            found.as_ref(),
            Some(principal),
            "the lookup returns the registered principal"
        );

        let stored = require_send(credentials.verifier(principal.id().clone()))
            .await
            .expect("a lookup for a registered verifier answers without a fault")
            .expect("the credential store holds a verifier for a registered principal");
        assert!(
            stored.expose() == verifier.expose(),
            "the credential store returns the registered verifier"
        );

        let variant = principal.name().as_str().to_ascii_uppercase();
        if let Ok(variant) = PrincipalName::parse(&variant) {
            let differs = variant != *principal.name()
                && expected.iter().all(|(other, _)| other.name() != &variant);
            if differs {
                let folded = require_send(lookup.resolve(variant))
                    .await
                    .expect("a lookup for a case variant answers without a fault");
                assert!(
                    folded.is_none(),
                    "a case variant must resolve to None because names are never folded"
                );
            }
        }
    }

    let absent_name = absent_name(expected);
    let absent_id = absent_principal(expected);
    for round in 0..ROUNDS {
        let candidate = PrincipalName::parse(&format!("{}-{round}", absent_name.as_str()))
            .expect("the derived name stays inside the accepted alphabet");
        let resolved = require_send(lookup.resolve(candidate))
            .await
            .expect("a lookup for an unknown name answers without a fault");
        assert!(
            resolved.is_none(),
            "an unknown principal name must resolve to None"
        );

        let candidate = PrincipalId::parse(&format!("{}-{round}", absent_id.as_str()))
            .expect("the derived identifier stays inside the accepted alphabet");
        let stored = require_send(credentials.verifier(candidate))
            .await
            .expect("a lookup for an unknown identifier answers without a fault");
        assert!(
            stored.is_none(),
            "an unknown principal identifier must return no verifier"
        );
    }

    // Dynamic registration, duplicate subject/name refusal, lookup by id,
    // keyset pagination, and deletion.
    let dyn_verifier = CredentialVerifier::parse(
        "$argon2id$v=19$m=19456,t=2,p=1$2OVFSwAmGsehKanKntqReQ$VCHj2EumyBefSHJ3xJvwYrVNCmmqMUv/A+wt9DI0kAA",
    )
    .expect("valid verifier");
    let p1_id =
        PrincipalId::parse(&format!("{}-dyn-1", absent_id.as_str())).expect("valid principal id");
    let p1_name = PrincipalName::parse(&format!("{}-dyn-1", absent_name.as_str()))
        .expect("valid principal name");
    let p1 = Principal::new(p1_id.clone(), p1_name.clone()).with_profile(
        PrincipalProfile::new(Some("Dynamic One"), Some("dyn1@example.test"), true)
            .expect("valid profile"),
    );
    let p2_id =
        PrincipalId::parse(&format!("{}-dyn-2", absent_id.as_str())).expect("valid principal id");
    let p2_name = PrincipalName::parse(&format!("{}-dyn-2", absent_name.as_str()))
        .expect("valid principal name");
    let p2 = Principal::new(p2_id.clone(), p2_name);

    assert_eq!(
        require_send(admin.register(p1.clone(), dyn_verifier.clone(), now))
            .await
            .expect("registering a fresh principal answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(admin.register(p1.clone(), dyn_verifier.clone(), now))
            .await
            .expect("registering a duplicate subject answers without a fault"),
        Creation::Duplicate
    );
    let dup_name_principal = Principal::new(
        PrincipalId::parse(&format!("{}-dyn-dup", absent_id.as_str())).expect("valid id"),
        p1_name.clone(),
    );
    assert_eq!(
        require_send(admin.register(dup_name_principal, dyn_verifier.clone(), now))
            .await
            .expect("registering a duplicate name answers without a fault"),
        Creation::Duplicate
    );
    assert_eq!(
        require_send(admin.register(p2.clone(), dyn_verifier.clone(), now))
            .await
            .expect("registering a second fresh principal answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(lookup.find(p1_id.clone()))
            .await
            .expect("find answers after register"),
        Some(p1.clone())
    );
    assert_eq!(
        require_send(lookup.resolve(p1_name))
            .await
            .expect("resolve answers after register"),
        Some(p1)
    );
    let stored_verifier = require_send(credentials.verifier(p1_id.clone()))
        .await
        .expect("verifier lookup answers after register")
        .expect("verifier exists after register");
    assert!(stored_verifier.expose() == dyn_verifier.expose());

    let mut seen: Vec<String> = Vec::new();
    let mut cursor: Option<PrincipalId> = None;
    loop {
        let page = require_send(admin.list(cursor.clone(), 1))
            .await
            .expect("list answers without a fault");
        if page.is_empty() {
            break;
        }
        assert_eq!(page.len(), 1, "limit=1 returns at most one principal");
        let id = page[0].id().clone();
        if let Some(prev) = seen.last() {
            assert!(
                id.as_str() > prev.as_str(),
                "listed principal identifiers must be strictly ascending"
            );
        }
        seen.push(id.as_str().to_owned());
        cursor = Some(id);
        assert!(
            seen.len() <= expected.len() + 16,
            "pagination must terminate"
        );
    }
    assert!(seen.iter().any(|id| id == p1_id.as_str()));
    assert!(seen.iter().any(|id| id == p2_id.as_str()));

    assert_eq!(
        require_send(admin.delete(p1_id.clone()))
            .await
            .expect("deleting an existing principal answers without a fault"),
        Deletion::Deleted
    );
    assert_eq!(
        require_send(admin.delete(p1_id.clone()))
            .await
            .expect("deleting an absent principal answers without a fault"),
        Deletion::Unknown
    );
    assert!(
        require_send(lookup.find(p1_id.clone()))
            .await
            .expect("find answers after delete")
            .is_none()
    );
    assert!(
        require_send(credentials.verifier(p1_id))
            .await
            .expect("verifier answers after delete")
            .is_none()
    );
    assert_eq!(
        require_send(admin.delete(p2_id))
            .await
            .expect("cleanup delete succeeds"),
        Deletion::Deleted
    );

    principals_mfa_and_passkeys(lookup, credentials, totp, passkeys, admin, now).await;
    principals_put(lookup, credentials, totp, passkeys, admin, now).await;
    principals_lazy_future(
        lookup,
        totp,
        passkeys,
        admin,
        &format!("{}-lazy", absent_id.as_str()),
        &format!("{}-lazy", absent_name.as_str()),
        now,
    )
    .await;
}

/// Verifies atomic idempotent [`PrincipalAdmin::put`] creation, verifier
/// requirement on insert, verifier preservation when omitted on update,
/// verifier rotation when supplied on update, preservation of enrolled TOTP
/// factors, recovery codes, and passkeys, cross-principal name-conflict
/// refusal, and concurrent creation/update races.
async fn principals_put(
    lookup: &dyn PrincipalLookup,
    credentials: &dyn CredentialStore,
    totp: &dyn TotpStore,
    passkeys: &dyn PasskeyStore,
    admin: &dyn PrincipalAdmin,
    now: Timestamp,
) {
    let runtime = Handle::current();
    let v1 = CredentialVerifier::parse(
        "$argon2id$v=19$m=19456,t=2,p=1$2OVFSwAmGsehKanKntqReQ$VCHj2EumyBefSHJ3xJvwYrVNCmmqMUv/A+wt9DI0kAA",
    )
    .expect("valid v1 verifier");
    let v2 = CredentialVerifier::parse(
        "$argon2id$v=19$m=19456,t=2,p=1$c2Vjb25kc2FsdDEyMzQ1Ng$7u1wA8rL9pM3qN5vX2yZ4bC6dE8fG0hJ1kL2mN3oP4Q",
    )
    .expect("valid v2 verifier");

    let p1_id = PrincipalId::parse("conformance-put-p1").expect("valid p1 id");
    let p1_name_v1 = PrincipalName::parse("conformance-put-alice").expect("valid p1 name");
    let p1_name_v2 =
        PrincipalName::parse("conformance-put-alice-renamed").expect("valid p1 rename");
    let p2_id = PrincipalId::parse("conformance-put-p2").expect("valid p2 id");
    let p2_name = PrincipalName::parse("conformance-put-bob").expect("valid p2 name");
    let p3_id = PrincipalId::parse("conformance-put-p3").expect("valid p3 id");
    let race_id = PrincipalId::parse("conformance-put-race").expect("valid race id");

    let p1_initial = Principal::new(p1_id.clone(), p1_name_v1.clone()).with_profile(
        PrincipalProfile::new(Some("Alice Initial"), Some("alice1@example.test"), false)
            .expect("valid profile"),
    );

    // 1. Creating a brand-new principal without a verifier fails closed with VerifierRequired.
    assert_eq!(
        require_send(admin.put(p1_initial.clone(), None, now))
            .await
            .expect("put without verifier answers without a fault"),
        PrincipalPutOutcome::VerifierRequired,
        "creating a new principal without a credential verifier must return VerifierRequired"
    );
    assert!(
        require_send(lookup.find(p1_id.clone()))
            .await
            .expect("find answers without a fault")
            .is_none()
    );
    assert!(
        require_send(lookup.resolve(p1_name_v1.clone()))
            .await
            .expect("resolve answers without a fault")
            .is_none()
    );
    assert!(
        require_send(credentials.verifier(p1_id.clone()))
            .await
            .expect("verifier answers without a fault")
            .is_none()
    );

    // 2. Creating a brand-new principal with a verifier returns Created.
    assert_eq!(
        require_send(admin.put(p1_initial.clone(), Some(v1.clone()), now))
            .await
            .expect("put creating principal with verifier answers without a fault"),
        PrincipalPutOutcome::Created
    );
    assert_eq!(
        require_send(lookup.find(p1_id.clone()))
            .await
            .expect("find answers after put create"),
        Some(p1_initial)
    );
    assert!(
        require_send(credentials.verifier(p1_id.clone()))
            .await
            .expect("verifier answers after put create")
            .expect("verifier exists")
            .expose()
            == v1.expose()
    );

    // 3. Enroll TOTP factor (with consumed step), recovery codes, and a passkey
    //    (with non-zero sign count) on p1 to prove PUT updates preserve all MFA factors.
    let totp_secret = TotpSecret::from_bytes(vec![0x77_u8; 32]).expect("valid TOTP secret");
    let totp_factor = TotpFactor::new(TotpHash::Sha256, totp_secret, None, now);
    let recovery_hashes = vec![
        RecoveryCodeHash::from_bytes([0x91_u8; DIGEST_LENGTH]),
        RecoveryCodeHash::from_bytes([0x92_u8; DIGEST_LENGTH]),
    ];
    assert_eq!(
        require_send(totp.set_totp(p1_id.clone(), totp_factor.clone(), recovery_hashes.clone()))
            .await
            .expect("enrolling TOTP succeeds"),
        TotpStoreOutcome::Stored
    );
    assert_eq!(
        require_send(totp.consume_totp_step(p1_id.clone(), 42))
            .await
            .expect("advancing TOTP step succeeds"),
        TotpStepOutcome::Accepted
    );

    let passkey_signing = Ed25519SigningKey::from_seed([0x78_u8; 32]);
    let passkey_pub = PasskeyPublicKey::ed25519(passkey_signing.public_key().as_bytes())
        .expect("valid passkey public key");
    let passkey_id =
        PasskeyCredentialId::from_bytes(b"conformance-put-passkey".to_vec()).expect("valid id");
    let passkey = PasskeyCredential::new(
        passkey_id.clone(),
        p1_id.clone(),
        passkey_pub,
        7,
        now,
        Some(at(now, 5_000)),
        "PUT Preserved Passkey",
    )
    .expect("valid passkey");
    assert_eq!(
        require_send(passkeys.register_passkey(passkey.clone()))
            .await
            .expect("registering passkey succeeds"),
        Creation::Created
    );

    // 4. Update p1 profile and rename without supplying a verifier:
    //    existing password verifier, TOTP factor, recovery codes, and passkey
    //    must all stay completely intact.
    let p1_renamed = Principal::new(p1_id.clone(), p1_name_v2.clone()).with_profile(
        PrincipalProfile::new(Some("Alice Renamed"), Some("alice2@example.test"), true)
            .expect("valid profile"),
    );
    assert_eq!(
        require_send(admin.put(p1_renamed.clone(), None, at(now, 10_000)))
            .await
            .expect("put updating profile and name without verifier answers without a fault"),
        PrincipalPutOutcome::Updated
    );
    assert_eq!(
        require_send(lookup.find(p1_id.clone()))
            .await
            .expect("find answers after update"),
        Some(p1_renamed.clone())
    );
    assert!(
        require_send(lookup.resolve(p1_name_v1))
            .await
            .expect("resolve old name answers")
            .is_none(),
        "old principal name must no longer resolve after rename"
    );
    assert_eq!(
        require_send(lookup.resolve(p1_name_v2.clone()))
            .await
            .expect("resolve new name answers"),
        Some(p1_renamed.clone())
    );
    assert!(
        require_send(credentials.verifier(p1_id.clone()))
            .await
            .expect("verifier answers after None-verifier update")
            .expect("existing verifier preserved")
            .expose()
            == v1.expose(),
        "put with verifier = None must preserve the existing password verifier verbatim"
    );

    // Assert MFA preservation helper checks.
    let stored_totp = require_send(totp.totp_factor(p1_id.clone()))
        .await
        .expect("totp_factor answers")
        .expect("TOTP factor must survive PrincipalAdmin::put");
    assert_eq!(stored_totp.algorithm(), totp_factor.algorithm());
    assert!(stored_totp.secret() == totp_factor.secret());
    assert_eq!(stored_totp.last_used_step(), Some(42));
    assert_eq!(
        require_send(totp.recovery_code_count(p1_id.clone()))
            .await
            .expect("recovery_code_count answers"),
        2,
        "recovery codes must survive PrincipalAdmin::put"
    );
    for hash in &recovery_hashes {
        assert!(
            require_send(totp.has_recovery_code(p1_id.clone(), *hash))
                .await
                .expect("has_recovery_code answers"),
            "every recovery code hash must survive PrincipalAdmin::put"
        );
    }
    assert_eq!(
        require_send(passkeys.find_passkey(passkey_id.clone()))
            .await
            .expect("find_passkey answers"),
        Some(passkey.clone()),
        "enrolled passkey must survive PrincipalAdmin::put"
    );

    // 5. Update p1 with a new password verifier: replaces verifier and still preserves MFA.
    assert_eq!(
        require_send(admin.put(p1_renamed.clone(), Some(v2.clone()), at(now, 20_000)))
            .await
            .expect("put replacing verifier answers without a fault"),
        PrincipalPutOutcome::Updated
    );
    assert!(
        require_send(credentials.verifier(p1_id.clone()))
            .await
            .expect("verifier answers after rotation")
            .expect("rotated verifier exists")
            .expose()
            == v2.expose(),
        "put with Some(verifier) must replace the stored password verifier"
    );
    assert!(
        require_send(totp.totp_summary(p1_id.clone()))
            .await
            .expect("totp_summary answers after verifier rotation")
            == Some(TotpFactorSummary {
                algorithm: TotpHash::Sha256,
                recovery_codes_remaining: 2,
            }),
        "TOTP factor and recovery codes must survive password verifier replacement"
    );
    assert_eq!(
        require_send(passkeys.list_passkeys(p1_id.clone()))
            .await
            .expect("list_passkeys answers after verifier rotation"),
        vec![passkey.clone()],
        "passkeys must survive password verifier replacement"
    );

    // 6. Cross-principal name conflicts must fail closed on both create and update
    //    without corrupting either principal.
    let p2 = Principal::new(p2_id.clone(), p2_name.clone());
    assert_eq!(
        require_send(admin.put(p2.clone(), Some(v1.clone()), now))
            .await
            .expect("put creating second principal succeeds"),
        PrincipalPutOutcome::Created
    );

    let p3_colliding = Principal::new(p3_id.clone(), p2_name.clone());
    assert_eq!(
        require_send(admin.put(p3_colliding, Some(v1.clone()), now))
            .await
            .expect("create with colliding name answers without a fault"),
        PrincipalPutOutcome::NameConflict,
        "creating a principal with another principal's name must return NameConflict"
    );
    assert!(
        require_send(lookup.find(p3_id))
            .await
            .expect("find answers")
            .is_none(),
        "refused colliding create must not persist the principal"
    );

    let p1_colliding = Principal::new(p1_id.clone(), p2_name.clone()).with_profile(
        PrincipalProfile::new(Some("Should Not Persist"), None, false).expect("valid profile"),
    );
    assert_eq!(
        require_send(admin.put(p1_colliding, Some(v1.clone()), at(now, 30_000)))
            .await
            .expect("rename to colliding name answers without a fault"),
        PrincipalPutOutcome::NameConflict,
        "renaming a principal to another principal's name must return NameConflict"
    );
    assert_eq!(
        require_send(lookup.find(p1_id.clone()))
            .await
            .expect("find p1 after conflict"),
        Some(p1_renamed),
        "refused colliding rename must not mutate the source principal"
    );
    assert!(
        require_send(credentials.verifier(p1_id.clone()))
            .await
            .expect("verifier p1 after conflict")
            .expect("verifier exists")
            .expose()
            == v2.expose(),
        "refused colliding rename must not alter the source principal's verifier"
    );
    assert_eq!(
        require_send(lookup.find(p2_id.clone()))
            .await
            .expect("find p2 after conflict"),
        Some(p2.clone()),
        "refused colliding rename must not mutate the owning principal"
    );
    assert_eq!(
        require_send(lookup.resolve(p2_name))
            .await
            .expect("resolve p2 after conflict"),
        Some(p2)
    );
    assert_eq!(
        require_send(passkeys.find_passkey(passkey_id))
            .await
            .expect("find_passkey after conflict"),
        Some(passkey)
    );

    // 7. Six-caller concurrent Barrier race on PUT for a brand-new principal:
    //    exactly 1 Created and 5 Updated, settling on one complete candidate.
    let race_name = PrincipalName::parse("conformance-put-race").expect("valid race name");
    let candidates: Vec<Principal> = (0..CALLERS)
        .map(|idx| {
            Principal::new(race_id.clone(), race_name.clone()).with_profile(
                PrincipalProfile::new(Some(&format!("Race Winner {idx}")), None, false)
                    .expect("valid profile"),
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
            let candidate_verifier = v1.clone();
            threads.push(scope.spawn(move || {
                barrier.wait();
                runtime
                    .block_on(require_send(admin.put(
                        payload,
                        Some(candidate_verifier),
                        now,
                    )))
                    .expect("concurrent PrincipalAdmin::put answers without a fault")
            }));
        }
        for thread in threads {
            match thread.join().expect("principal put race caller completes") {
                PrincipalPutOutcome::Created => created += 1,
                PrincipalPutOutcome::Updated => updated += 1,
                other => panic!("unexpected concurrent PrincipalAdmin::put outcome: {other:?}"),
            }
        }
    });
    assert_eq!(
        (created, updated),
        (1, CALLERS as u32 - 1),
        "exactly one concurrent caller must create a brand-new principal and five must update it"
    );
    let settled = require_send(lookup.find(race_id.clone()))
        .await
        .expect("find after principal put race succeeds")
        .expect("race principal exists");
    assert!(
        candidates.iter().any(|candidate| candidate == &settled),
        "settled principal must equal one complete candidate written during the race"
    );

    for id in [p1_id, p2_id, race_id] {
        assert_eq!(
            require_send(admin.delete(id))
                .await
                .expect("cleanup delete answers without a fault"),
            Deletion::Deleted
        );
    }
}

/// Asserts the MFA, recovery-code, and passkey contract across
/// [`PrincipalLookup`], [`CredentialStore`], [`TotpStore`], [`PasskeyStore`],
/// and [`PrincipalAdmin`].
async fn principals_mfa_and_passkeys(
    lookup: &dyn PrincipalLookup,
    credentials: &dyn CredentialStore,
    totp: &dyn TotpStore,
    passkeys: &dyn PasskeyStore,
    admin: &dyn PrincipalAdmin,
    now: Timestamp,
) {
    let runtime = Handle::current();
    let created_at = now;
    let unknown_pid = PrincipalId::parse("conformance-mfa-unknown").expect("valid principal id");
    let pid = PrincipalId::parse("conformance-mfa-principal").expect("valid principal id");
    let pname = PrincipalName::parse("conformance-mfa-principal").expect("valid principal name");
    let verifier = CredentialVerifier::parse(
        "$argon2id$v=19$m=19456,t=2,p=1$2OVFSwAmGsehKanKntqReQ$VCHj2EumyBefSHJ3xJvwYrVNCmmqMUv/A+wt9DI0kAA",
    )
    .expect("valid conformance verifier");

    let secret = TotpSecret::from_bytes(vec![0x5a_u8; 32]).expect("32-byte TOTP secret is valid");
    let factor = TotpFactor::new(TotpHash::Sha256, secret, None, created_at);
    let recovery_hashes = vec![
        RecoveryCodeHash::from_bytes([0x11_u8; DIGEST_LENGTH]),
        RecoveryCodeHash::from_bytes([0x22_u8; DIGEST_LENGTH]),
        RecoveryCodeHash::from_bytes([0x33_u8; DIGEST_LENGTH]),
        RecoveryCodeHash::from_bytes([0x44_u8; DIGEST_LENGTH]),
    ];
    let absent_hash = RecoveryCodeHash::from_bytes([0xee_u8; DIGEST_LENGTH]);

    // 1. Unknown principal must return PrincipalUnknown on set_totp and None on lookups.
    assert_eq!(
        require_send(totp.set_totp(unknown_pid.clone(), factor.clone(), recovery_hashes.clone()))
            .await
            .expect("set_totp on unknown principal answers without a fault"),
        TotpStoreOutcome::PrincipalUnknown,
        "set_totp must report PrincipalUnknown for an unregistered principal"
    );
    assert!(
        require_send(totp.totp_factor(unknown_pid.clone()))
            .await
            .expect("totp_factor on unknown principal answers without a fault")
            .is_none(),
        "an unregistered principal must hold no TOTP factor"
    );
    assert!(
        require_send(totp.totp_summary(unknown_pid.clone()))
            .await
            .expect("totp_summary on unknown principal answers without a fault")
            .is_none(),
        "an unregistered principal must report None for totp_summary"
    );
    assert_eq!(
        require_send(totp.consume_totp_step(unknown_pid.clone(), 1))
            .await
            .expect("consume_totp_step on unknown principal answers without a fault"),
        TotpStepOutcome::Unknown,
        "consume_totp_step must report Unknown when no TOTP factor exists"
    );

    // 2. Register a fresh test principal, verify unenrolled totp_summary is None,
    //    then store its TOTP factor and recovery hashes.
    let principal = Principal::new(pid.clone(), pname);
    assert_eq!(
        require_send(admin.register(principal, verifier, now))
            .await
            .expect("registering the MFA conformance principal answers without a fault"),
        Creation::Created
    );
    assert!(
        require_send(totp.totp_summary(pid.clone()))
            .await
            .expect("totp_summary on unenrolled principal answers without a fault")
            .is_none(),
        "an unenrolled principal must report None for totp_summary"
    );

    assert_eq!(
        require_send(totp.set_totp(pid.clone(), factor.clone(), recovery_hashes.clone()))
            .await
            .expect("set_totp for a registered principal answers without a fault"),
        TotpStoreOutcome::Stored
    );

    let stored_factor = require_send(totp.totp_factor(pid.clone()))
        .await
        .expect("totp_factor answers without a fault")
        .expect("stored TOTP factor must be retrievable");
    assert_eq!(
        stored_factor.algorithm(),
        factor.algorithm(),
        "totp_factor preserves the exact hash algorithm"
    );
    assert!(
        stored_factor.secret() == factor.secret(),
        "totp_factor preserves the exact shared secret"
    );
    assert_eq!(
        stored_factor.last_used_step(),
        None,
        "totp_factor preserves an unset last_used_step"
    );
    assert_eq!(
        stored_factor.created_at(),
        created_at,
        "totp_factor preserves the enrollment timestamp"
    );

    assert_eq!(
        require_send(totp.totp_summary(pid.clone()))
            .await
            .expect("totp_summary answers without a fault"),
        Some(TotpFactorSummary {
            algorithm: factor.algorithm(),
            recovery_codes_remaining: recovery_hashes.len() as u32,
        }),
        "totp_summary must match the enrolled algorithm and remaining recovery code count"
    );
    assert_eq!(
        require_send(totp.recovery_code_count(pid.clone()))
            .await
            .expect("recovery_code_count answers without a fault"),
        recovery_hashes.len() as u32,
        "recovery_code_count matches the stored recovery hash count"
    );
    for hash in &recovery_hashes {
        assert!(
            require_send(totp.has_recovery_code(pid.clone(), *hash))
                .await
                .expect("has_recovery_code answers without a fault"),
            "every stored recovery hash must report present"
        );
    }
    assert!(
        !require_send(totp.has_recovery_code(pid.clone(), absent_hash))
            .await
            .expect("has_recovery_code for absent hash answers without a fault"),
        "an absent recovery hash must report false"
    );

    // 3. Monotonic consume_totp_step semantics.
    assert_eq!(
        require_send(totp.consume_totp_step(pid.clone(), 100))
            .await
            .expect("advancing to step 100 answers without a fault"),
        TotpStepOutcome::Accepted
    );
    let updated_factor = require_send(totp.totp_factor(pid.clone()))
        .await
        .expect("totp_factor answers after step advance")
        .expect("TOTP factor remains present");
    assert_eq!(
        updated_factor.last_used_step(),
        Some(100),
        "consume_totp_step persists the accepted step"
    );
    assert_eq!(
        require_send(totp.consume_totp_step(pid.clone(), 100))
            .await
            .expect("replaying step 100 answers without a fault"),
        TotpStepOutcome::Replayed,
        "replaying the current TOTP step must return Replayed"
    );
    assert_eq!(
        require_send(totp.consume_totp_step(pid.clone(), 99))
            .await
            .expect("replaying step 99 answers without a fault"),
        TotpStepOutcome::Replayed,
        "replaying an older TOTP step must return Replayed"
    );

    // 4. Six-caller barrier race on consume_totp_step(200): exactly 1 Accepted, 5 Replayed.
    {
        let barrier = Barrier::new(CALLERS);
        let mut accepted = 0_u32;
        let mut replayed = 0_u32;
        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for _ in 0..CALLERS {
                let runtime = &runtime;
                let barrier = &barrier;
                let target_pid = pid.clone();
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(totp.consume_totp_step(target_pid, 200)))
                        .expect("concurrent consume_totp_step answers without a fault")
                }));
            }
            for thread in threads {
                match thread.join().expect("TOTP step race caller completes") {
                    TotpStepOutcome::Accepted => accepted += 1,
                    TotpStepOutcome::Replayed => replayed += 1,
                    other => panic!("unexpected concurrent consume_totp_step outcome: {other:?}"),
                }
            }
        });
        assert_eq!(
            (accepted, replayed),
            (1, CALLERS as u32 - 1),
            "exactly one concurrent caller must accept TOTP step 200 and five must see Replayed"
        );
        let after_race = require_send(totp.totp_factor(pid.clone()))
            .await
            .expect("totp_factor answers after step race")
            .expect("TOTP factor remains present");
        assert_eq!(after_race.last_used_step(), Some(200));
    }

    // 5. Six-caller barrier race on consume_recovery_code: exactly 1 Consumed, 5 Unknown.
    {
        let target_hash = recovery_hashes[0];
        let barrier = Barrier::new(CALLERS);
        let mut consumed = 0_u32;
        let mut unknown = 0_u32;
        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for _ in 0..CALLERS {
                let runtime = &runtime;
                let barrier = &barrier;
                let target_pid = pid.clone();
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(
                            totp.consume_recovery_code(target_pid, target_hash),
                        ))
                        .expect("concurrent consume_recovery_code answers without a fault")
                }));
            }
            for thread in threads {
                match thread.join().expect("recovery code race caller completes") {
                    RecoveryCodeOutcome::Consumed => consumed += 1,
                    RecoveryCodeOutcome::Unknown => unknown += 1,
                    other => {
                        panic!("unexpected concurrent consume_recovery_code outcome: {other:?}")
                    }
                }
            }
        });
        assert_eq!(
            (consumed, unknown),
            (1, CALLERS as u32 - 1),
            "exactly one concurrent caller must consume a recovery code and five must see Unknown"
        );
        assert_eq!(
            require_send(totp.recovery_code_count(pid.clone()))
                .await
                .expect("recovery_code_count answers after consumption"),
            (recovery_hashes.len() - 1) as u32,
            "recovery_code_count must decrement by one after consumption"
        );
        assert_eq!(
            require_send(totp.totp_summary(pid.clone()))
                .await
                .expect("totp_summary answers after recovery code consumption"),
            Some(TotpFactorSummary {
                algorithm: factor.algorithm(),
                recovery_codes_remaining: (recovery_hashes.len() - 1) as u32,
            }),
            "totp_summary must reflect the decremented recovery code count"
        );
        assert!(
            !require_send(totp.has_recovery_code(pid.clone(), target_hash))
                .await
                .expect("has_recovery_code answers after consumption"),
            "consumed recovery hash must no longer be present"
        );
    }

    // 6. delete_totp removes factor, summary, and all remaining recovery codes.
    assert_eq!(
        require_send(totp.delete_totp(pid.clone()))
            .await
            .expect("delete_totp answers without a fault"),
        Deletion::Deleted
    );
    assert!(
        require_send(totp.totp_factor(pid.clone()))
            .await
            .expect("totp_factor answers after delete_totp")
            .is_none(),
        "delete_totp must remove the TOTP factor"
    );
    assert!(
        require_send(totp.totp_summary(pid.clone()))
            .await
            .expect("totp_summary answers after delete_totp")
            .is_none(),
        "delete_totp must clear totp_summary to None"
    );
    assert_eq!(
        require_send(totp.recovery_code_count(pid.clone()))
            .await
            .expect("recovery_code_count answers after delete_totp"),
        0,
        "delete_totp must remove all remaining recovery codes"
    );
    assert!(
        !require_send(totp.has_recovery_code(pid.clone(), recovery_hashes[1]))
            .await
            .expect("has_recovery_code answers after delete_totp"),
        "remaining recovery codes must be absent after delete_totp"
    );
    assert_eq!(
        require_send(totp.delete_totp(pid.clone()))
            .await
            .expect("second delete_totp answers without a fault"),
        Deletion::Unknown,
        "a second delete_totp must report Deletion::Unknown"
    );

    // 7. Passkey lifecycle for ES256 and Ed25519 credentials.
    let es256_signing =
        Es256SigningKey::from_scalar([0x31_u8; 32]).expect("nonzero P-256 scalar is valid");
    let (es256_x, es256_y) = es256_signing.public_key().coordinates();
    let es256_pub = PasskeyPublicKey::es256(es256_x, es256_y)
        .expect("on-curve P-256 key constructs PasskeyPublicKey");
    let ed25519_signing = Ed25519SigningKey::from_seed([0x32_u8; 32]);
    let ed25519_pub = PasskeyPublicKey::ed25519(ed25519_signing.public_key().as_bytes())
        .expect("valid Ed25519 key constructs PasskeyPublicKey");

    let es256_id = PasskeyCredentialId::from_bytes(b"conformance-passkey-es256".to_vec())
        .expect("valid credential id");
    let ed25519_id = PasskeyCredentialId::from_bytes(b"conformance-passkey-ed25519".to_vec())
        .expect("valid credential id");
    let unknown_cred_id = PasskeyCredentialId::from_bytes(b"conformance-passkey-unknown".to_vec())
        .expect("valid credential id");

    let es256_cred = PasskeyCredential::new(
        es256_id.clone(),
        pid.clone(),
        es256_pub,
        0,
        created_at,
        None,
        "Primary ES256 Key",
    )
    .expect("valid ES256 passkey credential");
    let ed25519_cred = PasskeyCredential::new(
        ed25519_id.clone(),
        pid.clone(),
        ed25519_pub,
        0,
        at(created_at, 1_000),
        None,
        "Backup Ed25519 Key",
    )
    .expect("valid Ed25519 passkey credential");

    assert_eq!(
        require_send(passkeys.register_passkey(es256_cred.clone()))
            .await
            .expect("registering ES256 passkey answers without a fault"),
        Creation::Created
    );
    assert_eq!(
        require_send(passkeys.register_passkey(es256_cred.clone()))
            .await
            .expect("registering duplicate passkey id answers without a fault"),
        Creation::Duplicate,
        "duplicate passkey credential id must report Creation::Duplicate"
    );
    let found_es256 = require_send(passkeys.find_passkey(es256_id.clone()))
        .await
        .expect("find_passkey answers without a fault")
        .expect("registered ES256 passkey must be retrievable");
    assert_eq!(found_es256, es256_cred);
    assert_eq!(
        found_es256.public_key().encode_cose(),
        es256_pub.encode_cose(),
        "find_passkey must preserve the exact COSE_Key encoding"
    );

    assert_eq!(
        require_send(passkeys.register_passkey(ed25519_cred.clone()))
            .await
            .expect("registering Ed25519 passkey answers without a fault"),
        Creation::Created
    );
    let listed = require_send(passkeys.list_passkeys(pid.clone()))
        .await
        .expect("list_passkeys answers without a fault");
    assert_eq!(
        listed.len(),
        2,
        "list_passkeys must return both ES256 and Ed25519 credentials for the principal"
    );
    assert!(
        listed.contains(&es256_cred) && listed.contains(&ed25519_cred),
        "list_passkeys must return exact stored ES256 and Ed25519 credentials"
    );

    // 8. Sign-count progression, counterless 0 -> 0, clone detection, and unknown lookup.
    let used_1 = at(created_at, 10_000);
    let used_2 = at(created_at, 20_000);
    let used_3 = at(created_at, 30_000);
    let used_4 = at(created_at, 40_000);

    assert_eq!(
        require_send(passkeys.update_passkey_sign_count(es256_id.clone(), 0, used_1))
            .await
            .expect("counterless 0 -> 0 update answers without a fault"),
        SignCountOutcome::Updated,
        "counterless 0 -> 0 sign_count must return Updated"
    );
    let after_zero = require_send(passkeys.find_passkey(es256_id.clone()))
        .await
        .expect("find_passkey answers")
        .expect("passkey exists");
    assert_eq!(after_zero.sign_count(), 0);
    assert_eq!(after_zero.last_used_at(), Some(used_1));

    assert_eq!(
        require_send(passkeys.update_passkey_sign_count(es256_id.clone(), 5, used_2))
            .await
            .expect("0 -> 5 update answers without a fault"),
        SignCountOutcome::Updated,
        "monotonic 0 -> 5 sign_count must return Updated"
    );
    assert_eq!(
        require_send(passkeys.update_passkey_sign_count(es256_id.clone(), 5, used_3))
            .await
            .expect("equal 5 -> 5 update answers without a fault"),
        SignCountOutcome::Cloned,
        "non-advancing 5 -> 5 sign_count must return Cloned"
    );
    assert_eq!(
        require_send(passkeys.update_passkey_sign_count(es256_id.clone(), 4, used_3))
            .await
            .expect("regressed 5 -> 4 update answers without a fault"),
        SignCountOutcome::Cloned,
        "regressed 5 -> 4 sign_count must return Cloned"
    );
    let after_clone = require_send(passkeys.find_passkey(es256_id.clone()))
        .await
        .expect("find_passkey answers")
        .expect("passkey exists");
    assert_eq!(after_clone.sign_count(), 5);
    assert_eq!(after_clone.last_used_at(), Some(used_2));

    assert_eq!(
        require_send(passkeys.update_passkey_sign_count(unknown_cred_id, 1, used_3))
            .await
            .expect("unknown credential update answers without a fault"),
        SignCountOutcome::Unknown,
        "unknown credential id must return SignCountOutcome::Unknown"
    );

    // 9. Six-caller barrier race on update_passkey_sign_count(10): exactly 1 Updated, 5 Cloned.
    {
        let barrier = Barrier::new(CALLERS);
        let mut updated = 0_u32;
        let mut cloned = 0_u32;
        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(CALLERS);
            for _ in 0..CALLERS {
                let runtime = &runtime;
                let barrier = &barrier;
                let target_cred = es256_id.clone();
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    runtime
                        .block_on(require_send(passkeys.update_passkey_sign_count(
                            target_cred,
                            10,
                            used_4,
                        )))
                        .expect("concurrent update_passkey_sign_count answers without a fault")
                }));
            }
            for thread in threads {
                match thread.join().expect("sign_count race caller completes") {
                    SignCountOutcome::Updated => updated += 1,
                    SignCountOutcome::Cloned => cloned += 1,
                    other => {
                        panic!("unexpected concurrent update_passkey_sign_count outcome: {other:?}")
                    }
                }
            }
        });
        assert_eq!(
            (updated, cloned),
            (1, CALLERS as u32 - 1),
            "exactly one concurrent caller must advance sign_count to 10 and five must see Cloned"
        );
        let after_race = require_send(passkeys.find_passkey(es256_id.clone()))
            .await
            .expect("find_passkey answers after sign_count race")
            .expect("passkey exists");
        assert_eq!(after_race.sign_count(), 10);
        assert_eq!(after_race.last_used_at(), Some(used_4));
    }

    // 10. Targeted delete_passkey and principal cascade deletion.
    assert_eq!(
        require_send(passkeys.delete_passkey(unknown_pid, es256_id.clone()))
            .await
            .expect("delete_passkey for wrong principal answers without a fault"),
        Deletion::Unknown,
        "delete_passkey must refuse removal when the principal does not own the credential"
    );
    assert_eq!(
        require_send(passkeys.delete_passkey(pid.clone(), es256_id.clone()))
            .await
            .expect("delete_passkey answers without a fault"),
        Deletion::Deleted
    );
    assert_eq!(
        require_send(passkeys.delete_passkey(pid.clone(), es256_id.clone()))
            .await
            .expect("second delete_passkey answers without a fault"),
        Deletion::Unknown
    );
    assert!(
        require_send(passkeys.find_passkey(es256_id))
            .await
            .expect("find_passkey answers after delete")
            .is_none(),
        "deleted passkey must no longer resolve"
    );
    assert_eq!(
        require_send(passkeys.find_passkey(ed25519_id.clone()))
            .await
            .expect("find_passkey answers for surviving passkey"),
        Some(ed25519_cred),
        "deleting one passkey must leave sibling passkeys intact"
    );

    // Re-enroll TOTP and recovery codes so deleting the principal verifies full cascade cleanup.
    assert_eq!(
        require_send(totp.set_totp(pid.clone(), factor, recovery_hashes))
            .await
            .expect("re-enrolling TOTP before principal deletion succeeds"),
        TotpStoreOutcome::Stored
    );
    assert_eq!(
        require_send(admin.delete(pid.clone()))
            .await
            .expect("deleting the principal answers without a fault"),
        Deletion::Deleted
    );
    assert!(
        require_send(lookup.find(pid.clone()))
            .await
            .expect("find answers after principal deletion")
            .is_none()
    );
    assert!(
        require_send(credentials.verifier(pid.clone()))
            .await
            .expect("verifier answers after principal deletion")
            .is_none(),
        "deleting a principal must cascade-delete its credential verifier"
    );
    assert!(
        require_send(totp.totp_factor(pid.clone()))
            .await
            .expect("totp_factor answers after principal deletion")
            .is_none(),
        "deleting a principal must cascade-delete its TOTP factor"
    );
    assert!(
        require_send(totp.totp_summary(pid.clone()))
            .await
            .expect("totp_summary answers after principal deletion")
            .is_none(),
        "deleting a principal must clear totp_summary"
    );
    assert_eq!(
        require_send(totp.recovery_code_count(pid.clone()))
            .await
            .expect("recovery_code_count answers after principal deletion"),
        0,
        "deleting a principal must cascade-delete its recovery codes"
    );
    assert!(
        require_send(passkeys.find_passkey(ed25519_id))
            .await
            .expect("find_passkey answers after principal deletion")
            .is_none(),
        "deleting a principal must cascade-delete its passkeys"
    );
    assert!(
        require_send(passkeys.list_passkeys(pid))
            .await
            .expect("list_passkeys answers after principal deletion")
            .is_empty(),
        "list_passkeys must be empty after principal deletion"
    );
}

/// Returns a principal name that no registered principal carries.
fn absent_name(registered: &[(Principal, CredentialVerifier)]) -> PrincipalName {
    ABSENT_PRINCIPALS
        .iter()
        .filter_map(|candidate| PrincipalName::parse(candidate).ok())
        .find(|candidate| {
            registered
                .iter()
                .all(|(principal, _)| principal.name() != candidate)
        })
        .expect("the suite requires one name that no registered principal carries")
}

/// Returns a principal identifier that no registered principal carries.
fn absent_principal(registered: &[(Principal, CredentialVerifier)]) -> PrincipalId {
    ABSENT_PRINCIPALS
        .iter()
        .filter_map(|candidate| PrincipalId::parse(candidate).ok())
        .find(|candidate| {
            registered
                .iter()
                .all(|(principal, _)| principal.id() != candidate)
        })
        .expect("the suite requires one identifier that no registered principal carries")
}
