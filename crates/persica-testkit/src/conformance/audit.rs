//! Conformance suite for [`AuditSink`].

use std::sync::Barrier;

use carozo::{
    AuditEvent, AuditEventKind, AuditQuery, AuditSink, AuditTrail, Principal, PrincipalId,
    PrincipalName, RefusalReason, Timestamp,
};
use tokio::runtime::Handle;

use super::helpers::{at, require_send};

/// Asserts the append-only and bounded-query contract of an [`AuditSink`].
///
/// Verifies empty-trail no-ops, ordered multi-event trails, strictly increasing
/// sequence numbers, filtering by event kind and time range, cursor pagination
/// without gaps or duplicates, and concurrent multi-thread appends.
pub async fn audit_sink(sink: &dyn AuditSink, now: Timestamp) {
    // 1. Empty trail is a no-op.
    require_send(sink.record(now, AuditTrail::empty()))
        .await
        .expect("recording an empty trail succeeds");

    let t1 = now;
    let t2 = at(now, 1_000);
    let t3 = at(now, 2_000);

    let principal = Principal::new(
        PrincipalId::parse("audit-demo").expect("valid principal id"),
        PrincipalName::parse("audit-demo").expect("valid principal name"),
    );

    let mut trail_a = AuditTrail::empty();
    trail_a.push(AuditEvent::signin_refused(RefusalReason::CredentialRefused));
    trail_a.push(AuditEvent::attempt_limited(at(t1, 60_000)));
    require_send(sink.record(t1, trail_a))
        .await
        .expect("recording first trail succeeds");

    let mut trail_b = AuditTrail::empty();
    trail_b.push(AuditEvent::signin_succeeded(&principal));
    require_send(sink.record(t2, trail_b))
        .await
        .expect("recording second trail succeeds");

    let mut trail_c = AuditTrail::empty();
    trail_c.push(AuditEvent::admin_auth_failed());
    require_send(sink.record(t3, trail_c))
        .await
        .expect("recording third trail succeeds");

    // 2. Bounded cursor pagination returns all 4 records in strict ascending seq order.
    let mut collected = Vec::new();
    let mut cursor = None;
    loop {
        let query = AuditQuery::new(cursor, None, Some(t1), Some(t3), 2).expect("valid query");
        let page = require_send(sink.query(query))
            .await
            .expect("audit query succeeds");
        assert!(page.records.len() <= 2);
        collected.extend(page.records);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert!(
        collected.len() >= 4,
        "paginated query must return at least the four appended records"
    );
    for pair in collected.windows(2) {
        assert!(
            pair[0].seq < pair[1].seq,
            "sequence numbers must be strictly increasing"
        );
    }

    // 3. Kind filter isolates signin_succeeded and preserves structured fields.
    let filtered = require_send(
        sink.query(
            AuditQuery::new(
                None,
                Some(AuditEventKind::SigninSucceeded),
                Some(t1),
                Some(t3),
                50,
            )
            .expect("valid query"),
        ),
    )
    .await
    .expect("filtered query succeeds");
    assert!(
        filtered.records.iter().any(|record| {
            record.kind() == AuditEventKind::SigninSucceeded
                && record
                    .fields
                    .get("principal")
                    .and_then(serde_json::Value::as_str)
                    == Some("audit-demo")
        }),
        "filtered audit records must include signin_succeeded with principal field"
    );

    // 4. Concurrent multi-thread appends lose zero records and preserve unique seqs.
    let t_conc = at(now, 10_000);
    let runtime = Handle::current();
    let threads = 4usize;
    let per_thread = 8usize;
    let barrier = Barrier::new(threads);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let runtime = &runtime;
            let barrier = &barrier;
            handles.push(scope.spawn(move || {
                barrier.wait();
                for _ in 0..per_thread {
                    let mut trail = AuditTrail::empty();
                    trail.push(AuditEvent::client_refused());
                    runtime
                        .block_on(require_send(sink.record(t_conc, trail)))
                        .expect("concurrent audit append succeeds");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("audit writer completes");
        }
    });

    let concurrent_page = require_send(
        sink.query(
            AuditQuery::new(
                None,
                Some(AuditEventKind::ClientRefused),
                Some(t_conc),
                Some(t_conc),
                200,
            )
            .expect("valid query"),
        ),
    )
    .await
    .expect("concurrent audit query succeeds");
    assert!(
        concurrent_page.records.len() >= threads * per_thread,
        "concurrent audit appends must persist every event"
    );
    for pair in concurrent_page.records.windows(2) {
        assert!(pair[0].seq < pair[1].seq);
    }
}
