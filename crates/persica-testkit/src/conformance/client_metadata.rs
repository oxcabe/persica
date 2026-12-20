//! Conformance suite for [`ClientMetadataResolver`].

use std::sync::Barrier;

use carozo::{
    CimdRejectionReason, Client, ClientIdentifier, ClientMetadataResolution,
    ClientMetadataResolver, ClientMetadataUrl, ClientOrigin, Timestamp,
};
use tokio::runtime::Handle;

use super::helpers::{CALLERS, require_send};
use super::lazy::client_metadata_lazy_future;

/// Asserts the contract of a [`ClientMetadataResolver`] capability.
///
/// This suite verifies exact resolution for a configured `resolved_url`,
/// [`ClientMetadataResolution::NotFound`] for `not_found_url`,
/// [`ClientMetadataResolution::Rejected`] with `expected_rejection` for
/// `rejected_url`, multi-threaded concurrent read consistency across all three
/// URLs under a [`Barrier`], and lazy-future deferral.
///
/// # Security Invariant
///
/// Every resolved client must carry [`ClientOrigin::MetadataDocument`] and a
/// [`ClientIdentifier::MetadataUrl`] matching the requested URL byte for byte.
/// Policy rejections travel as closed [`ClientMetadataResolution::Rejected`]
/// outcomes rather than infrastructure faults, and every lookup evaluates
/// freshness against explicit `now` without reading an ambient wall clock.
///
/// # Panics
///
/// Panics when the resolver reports an unexpected fault, returns a mismatched
/// client or origin, fails to isolate resolved, missing, and rejected URLs
/// under concurrency, or violates lazy-future deferral.
pub async fn client_metadata_resolver(
    resolver: &dyn ClientMetadataResolver,
    resolved_url: &ClientMetadataUrl,
    expected_client: &Client,
    not_found_url: &ClientMetadataUrl,
    rejected_url: &ClientMetadataUrl,
    expected_rejection: CimdRejectionReason,
    now: Timestamp,
) {
    assert_eq!(
        expected_client.origin(),
        ClientOrigin::MetadataDocument,
        "expected_client fixture must carry ClientOrigin::MetadataDocument"
    );
    assert_eq!(
        expected_client.id(),
        &ClientIdentifier::MetadataUrl(resolved_url.clone()),
        "expected_client fixture identifier must equal resolved_url"
    );

    // 1. Sequential resolution across resolved, not-found, and rejected URLs.
    match require_send(resolver.resolve(resolved_url.clone(), now))
        .await
        .expect("resolving a valid metadata URL answers without a fault")
    {
        ClientMetadataResolution::Resolved(client) => {
            assert_eq!(
                client.origin(),
                ClientOrigin::MetadataDocument,
                "resolved metadata client must carry ClientOrigin::MetadataDocument"
            );
            assert_eq!(
                client.id(),
                &ClientIdentifier::MetadataUrl(resolved_url.clone()),
                "resolved metadata client identifier must match the requested URL"
            );
            assert_eq!(
                client.as_ref(),
                expected_client,
                "resolved metadata client must match the expected validated policy"
            );
        }
        other => panic!("expected ClientMetadataResolution::Resolved, got {other:?}"),
    }

    assert_eq!(
        require_send(resolver.resolve(not_found_url.clone(), now))
            .await
            .expect("resolving an absent metadata URL answers without a fault"),
        ClientMetadataResolution::NotFound,
        "an absent metadata URL must report ClientMetadataResolution::NotFound"
    );

    assert_eq!(
        require_send(resolver.resolve(rejected_url.clone(), now))
            .await
            .expect("resolving a rejected metadata URL answers without a fault"),
        ClientMetadataResolution::Rejected(expected_rejection),
        "a policy-violating metadata URL must report the expected closed CimdRejectionReason"
    );

    // 2. Multi-threaded concurrent reads across resolved, not-found, and
    //    rejected URLs return consistent outcomes with zero cross-URL leakage.
    let runtime = Handle::current();
    let total_callers = CALLERS;
    for round in 0..4_u32 {
        let barrier = Barrier::new(total_callers);
        std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(total_callers);
            for slot in 0..total_callers {
                let runtime = &runtime;
                let barrier = &barrier;
                let mode = (slot + round as usize) % 3;
                let target_url = match mode {
                    0 => resolved_url.clone(),
                    1 => not_found_url.clone(),
                    _ => rejected_url.clone(),
                };
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    let outcome = runtime
                        .block_on(require_send(resolver.resolve(target_url, now)))
                        .expect(
                            "concurrent ClientMetadataResolver::resolve answers without a fault",
                        );
                    (mode, outcome)
                }));
            }
            for thread in threads {
                let (mode, outcome) = thread
                    .join()
                    .expect("client metadata resolution caller completes");
                match mode {
                    0 => match outcome {
                        ClientMetadataResolution::Resolved(client) => {
                            assert_eq!(
                                client.as_ref(),
                                expected_client,
                                "round {round}: concurrent resolve must return the exact validated client"
                            );
                        }
                        other => {
                            panic!(
                                "round {round}: expected Resolved under contention, got {other:?}"
                            )
                        }
                    },
                    1 => assert_eq!(
                        outcome,
                        ClientMetadataResolution::NotFound,
                        "round {round}: concurrent resolve of absent URL must return NotFound"
                    ),
                    _ => assert_eq!(
                        outcome,
                        ClientMetadataResolution::Rejected(expected_rejection),
                        "round {round}: concurrent resolve of rejected URL must return Rejected"
                    ),
                }
            }
        });
    }

    // 3. Lazy-future deferral: dropping an unpolled resolve future leaves
    //    subsequent polled resolution intact.
    client_metadata_lazy_future(
        resolver,
        resolved_url,
        &ClientMetadataResolution::Resolved(Box::new(expected_client.clone())),
        now,
    )
    .await;
}
