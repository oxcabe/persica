use crate::client::{ClientId, ClientIdentifier, ClientMetadataUrl};
use crate::federation::{ExternalIssuerUrl, TrustedIssuerId};
use crate::grant::GrantId;
use crate::key::{KeyId, PublicKeySet};
use crate::mfa::Acr;
use crate::port::CimdRejectionReason;
use crate::principal::PrincipalId;
use crate::time::Timestamp;

use super::*;
use crate::outcome::ErrorCode;
use proptest::prelude::*;

fn key_id_strategy() -> impl Strategy<Value = KeyId> {
    proptest::collection::vec(proptest::sample::select(b"AZaz09._-".to_vec()), 1..=16).prop_map(
        |bytes| {
            let value = String::from_utf8(bytes).expect("the alphabet is ASCII");
            KeyId::parse(&value).expect("the alphabet is accepted")
        },
    )
}

proptest! {
    // The trail preserves the order in which the caller appended the
    // events, and the decision carries the trail with the outcome.
    #[test]
    fn the_trail_preserves_the_order_of_the_appended_events(
        identifiers in proptest::collection::vec(key_id_strategy(), 0..=8),
        granted in any::<bool>(),
    ) {
        let expected: Vec<AuditEvent> = identifiers
            .iter()
            .map(|key_id| AuditEvent::KeySetPublished {
                keys: vec![key_id.clone()],
            })
            .collect();

        let mut trail = AuditTrail::empty();
        for event in &expected {
            trail.push(event.clone());
        }
        prop_assert_eq!(trail.events(), expected.as_slice());
        prop_assert_eq!(trail.len(), expected.len());
        prop_assert_eq!(trail.is_empty(), expected.is_empty());

        let decision = if granted {
            Decision::granted("value", trail)
        } else {
            Decision::denied(ProtocolError::new(ErrorCode::InvalidGrant), trail)
        };
        prop_assert_eq!(decision.audit.events(), expected.as_slice());
        prop_assert_eq!(decision.outcome.is_granted(), granted);
    }

    // A collected trail equals the trail that the caller appended one event
    // at a time.
    #[test]
    fn collecting_the_events_preserves_the_order(
        identifiers in proptest::collection::vec(key_id_strategy(), 0..=8),
    ) {
        let events: Vec<AuditEvent> = identifiers
            .iter()
            .map(|key_id| AuditEvent::KeySetPublished {
                keys: vec![key_id.clone()],
            })
            .collect();
        let collected: AuditTrail = events.iter().cloned().collect();
        let mut appended = AuditTrail::empty();
        appended.extend(events.iter().cloned());
        prop_assert_eq!(collected, appended);
    }
}

#[test]
fn an_event_names_the_published_keys_in_order() {
    use crate::key::PublicKey;
    let identifiers = ["first", "second"];
    let keys: Vec<PublicKey> = identifiers
        .iter()
        .enumerate()
        .map(|(index, identifier)| {
            let key_id = KeyId::parse(identifier).expect("a valid identifier");
            let (x, y) = carozo_crypto::Es256SigningKey::from_scalar(
                [u8::try_from(index + 1).expect("small index"); 32],
            )
            .expect("valid P-256 scalar")
            .public_key()
            .coordinates();
            PublicKey::es256(key_id, x, y).expect("valid P-256 public key")
        })
        .collect();
    let set = PublicKeySet::new(keys).expect("a non-empty set of distinct identifiers");

    let event = AuditEvent::key_set_published(&set);
    assert_eq!(event.kind(), "key_set_published");
    let expected: Vec<KeyId> = identifiers
        .iter()
        .map(|identifier| KeyId::parse(identifier).expect("a valid identifier"))
        .collect();
    assert_eq!(event, AuditEvent::KeySetPublished { keys: expected });
}

#[test]
fn every_audit_event_kind_round_trips_and_has_unique_index() {
    for (idx, kind) in AuditEventKind::ALL.iter().enumerate() {
        assert_eq!(kind.index(), idx);
        assert_eq!(AuditEventKind::parse(kind.as_str()), Some(*kind));
    }
    assert_eq!(AuditEventKind::parse("unknown_kind"), None);
}

#[test]
fn cloud_scale_admin_audit_events_project_closed_kinds_and_domain_fields() {
    let client = ClientId::parse("sample-app").expect("valid client id");
    let principal = PrincipalId::parse("demo").expect("valid principal id");

    let client_updated = AuditEvent::admin_client_updated(&client);
    assert_eq!(
        client_updated.event_kind(),
        AuditEventKind::AdminClientUpdated
    );
    assert_eq!(client_updated.kind(), "admin_client_updated");
    assert_eq!(
        client_updated
            .to_fields_map()
            .get("client")
            .and_then(|v| v.as_str()),
        Some("sample-app")
    );

    let principal_updated = AuditEvent::admin_principal_updated(&principal);
    assert_eq!(
        principal_updated.event_kind(),
        AuditEventKind::AdminPrincipalUpdated
    );
    assert_eq!(principal_updated.kind(), "admin_principal_updated");
    assert_eq!(
        principal_updated
            .to_fields_map()
            .get("principal")
            .and_then(|v| v.as_str()),
        Some("demo")
    );

    let token_reloaded = AuditEvent::admin_token_verifier_reloaded();
    assert_eq!(
        token_reloaded.event_kind(),
        AuditEventKind::AdminTokenVerifierReloaded
    );
    assert_eq!(token_reloaded.kind(), "admin_token_verifier_reloaded");
    assert!(token_reloaded.to_fields_map().is_empty());

    let mtls_reloaded = AuditEvent::mtls_trust_bundles_reloaded();
    assert_eq!(
        mtls_reloaded.event_kind(),
        AuditEventKind::MtlsTrustBundlesReloaded
    );
    assert_eq!(mtls_reloaded.kind(), "mtls_trust_bundles_reloaded");
    assert!(mtls_reloaded.to_fields_map().is_empty());

    let meta_url =
        ClientMetadataUrl::parse("https://agent.example.test/oauth/client.json").unwrap();
    let meta_ident = ClientIdentifier::from(meta_url.clone());
    let target_issuer = ExternalIssuerUrl::parse("https://mcp-as.example.test").unwrap();
    let trusted_id = TrustedIssuerId::parse("corp-idp").unwrap();
    let grant_id = GrantId::new([0x33; crate::entropy::IDENTIFIER_LENGTH]);

    let resolved = AuditEvent::client_metadata_resolved(&meta_url);
    assert_eq!(resolved.kind(), "client_metadata_resolved");
    assert_eq!(
        resolved
            .to_fields_map()
            .get("client")
            .and_then(|v| v.as_str()),
        Some("https://agent.example.test/oauth/client.json")
    );

    let rejected = AuditEvent::client_metadata_rejected(CimdRejectionReason::ForbiddenSecret);
    assert_eq!(rejected.kind(), "client_metadata_rejected");
    assert_eq!(
        rejected
            .to_fields_map()
            .get("reason")
            .and_then(|v| v.as_str()),
        Some("forbidden_secret")
    );

    let issued = AuditEvent::id_jag_issued(&meta_ident, &target_issuer);
    assert_eq!(issued.kind(), "id_jag_issued");
    assert_eq!(
        issued
            .to_fields_map()
            .get("target_issuer")
            .and_then(|v| v.as_str()),
        Some("https://mcp-as.example.test")
    );

    let exchanged = AuditEvent::id_jag_exchanged(&grant_id, &meta_ident, &trusted_id);
    assert_eq!(exchanged.kind(), "id_jag_exchanged");
    assert_eq!(
        exchanged
            .to_fields_map()
            .get("issuer")
            .and_then(|v| v.as_str()),
        Some("corp-idp")
    );

    let step_up = AuditEvent::step_up_unmet(&meta_ident, Acr::Level2);
    assert_eq!(step_up.kind(), "step_up_unmet");
    assert_eq!(
        step_up
            .to_fields_map()
            .get("required_acr")
            .and_then(|v| v.as_str()),
        Some("urn:carozo:acr:2")
    );

    let rar_refused = AuditEvent::authorization_details_refused(&meta_ident);
    assert_eq!(rar_refused.kind(), "authorization_details_refused");
    assert_eq!(
        rar_refused
            .to_fields_map()
            .get("client")
            .and_then(|v| v.as_str()),
        Some("https://agent.example.test/oauth/client.json")
    );
}

#[test]
fn audit_query_rejects_out_of_range_limits_and_inverted_windows() {
    assert_eq!(
        AuditQuery::new(None, None, None, None, 0),
        Err(AuditQueryError::LimitOutOfRange)
    );
    assert_eq!(
        AuditQuery::new(None, None, None, None, MAX_AUDIT_QUERY_LIMIT + 1),
        Err(AuditQueryError::LimitOutOfRange)
    );
    assert_eq!(
        AuditQuery::new(
            None,
            None,
            Some(Timestamp::from_millis(200)),
            Some(Timestamp::from_millis(100)),
            10,
        ),
        Err(AuditQueryError::InvertedTimeRange)
    );
    let ok = AuditQuery::new(
        Some(5),
        Some(AuditEventKind::SigninSucceeded),
        Some(Timestamp::from_millis(100)),
        Some(Timestamp::from_millis(200)),
        MAX_AUDIT_QUERY_LIMIT,
    )
    .expect("valid query");
    assert_eq!(ok.after_seq(), Some(5));
    assert_eq!(ok.kind(), Some(AuditEventKind::SigninSucceeded));
    assert_eq!(ok.limit(), MAX_AUDIT_QUERY_LIMIT);
}

proptest::proptest! {
    #[test]
    fn audit_query_enforces_limit_and_time_window_invariants(
        after_seq in proptest::option::of(proptest::num::u64::ANY),
        kind_idx in proptest::option::of(0usize..AuditEventKind::COUNT),
        since_ms in proptest::option::of(-1_000_000_i64..=1_000_000_i64),
        until_ms in proptest::option::of(-1_000_000_i64..=1_000_000_i64),
        limit in 0_u16..=500,
    ) {
        let kind = kind_idx.map(|i| AuditEventKind::ALL[i]);
        let since = since_ms.map(Timestamp::from_millis);
        let until = until_ms.map(Timestamp::from_millis);
        let result = AuditQuery::new(after_seq, kind, since, until, limit);
        let limit_ok = (1..=MAX_AUDIT_QUERY_LIMIT).contains(&limit);
        let range_ok = match (since_ms, until_ms) {
            (Some(s), Some(u)) => s <= u,
            _ => true,
        };
        if limit_ok && range_ok {
            let query = result.expect("valid audit query must succeed");
            proptest::prop_assert_eq!(query.after_seq(), after_seq);
            proptest::prop_assert_eq!(query.kind(), kind);
            proptest::prop_assert_eq!(query.limit(), limit);
        } else {
            proptest::prop_assert!(result.is_err());
        }
    }
}
