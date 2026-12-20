//! PostgreSQL append-only implementation of [`carozo::AuditSink`].
//!
//! # Security Invariant
//!
//! Each transaction appends one [`AuditTrail`]. Writers hold a common lock
//! until commit or rollback so readers can advance the sequence cursor
//! without skipping a late commit.
//! The `trg_audit_event_immutable` trigger in migration `0004` forbids any
//! `UPDATE` or `DELETE` against `audit_event`. Every query is strictly bounded
//! by `query.limit()`.

use carozo::{
    AuditEventKind, AuditPage, AuditQuery, AuditRecord, AuditSink, AuditTrail, PortFuture,
    Timestamp, Unavailable,
};
use sqlx::Row as _;

use super::{PostgresStore, row_decode_error};

/// Capability name reported when the audit sink database query fails.
const CAPABILITY: &str = "audit_sink";

impl AuditSink for PostgresStore {
    fn record(&self, recorded_at: Timestamp, trail: AuditTrail) -> PortFuture<'_, ()> {
        let pool = self.pool.clone();
        Box::pin(async move {
            if trail.is_empty() {
                return Ok(());
            }
            let now_ms = recorded_at.as_millis();
            // PostgreSQL allocates identities at INSERT time. Send the lock
            // request with BEGIN so it precedes every INSERT in one round trip.
            let mut tx = pool
                .begin_with(
                    "BEGIN; SELECT pg_advisory_xact_lock(\
                        hashtext('persica.audit'), 'audit_event'::regclass::int)",
                )
                .await
                .map_err(|_| Unavailable::new(CAPABILITY))?;
            for event in trail.events() {
                let fields_json =
                    serde_json::to_string(&serde_json::Value::Object(event.to_fields_map()))
                        .map_err(|_| Unavailable::new(CAPABILITY))?;
                sqlx::query(
                    "INSERT INTO audit_event (recorded_at, event_kind, fields) \
                     VALUES ($1, $2, $3::jsonb)",
                )
                .bind(now_ms)
                .bind(event.kind())
                .bind(fields_json)
                .execute(&mut *tx)
                .await
                .map_err(|_| Unavailable::new(CAPABILITY))?;
            }
            tx.commit()
                .await
                .map_err(|_| Unavailable::new(CAPABILITY))?;
            Ok(())
        })
    }

    fn query(&self, query: AuditQuery) -> PortFuture<'_, AuditPage> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let after_seq: Option<i64> = query
                .after_seq()
                .map(|seq| i64::try_from(seq).unwrap_or(i64::MAX));
            let kind: Option<&str> = query.kind().map(AuditEventKind::as_str);
            let since_ms: Option<i64> = query.since().map(Timestamp::as_millis);
            let until_ms: Option<i64> = query.until().map(Timestamp::as_millis);
            let limit = usize::from(query.limit());
            let fetch_limit = i64::try_from(limit + 1).map_err(|_| Unavailable::new(CAPABILITY))?;

            let rows = sqlx::query(
                "SELECT seq, recorded_at, event_kind, fields::text AS fields_text \
                   FROM audit_event \
                  WHERE ($1::bigint IS NULL OR seq > $1) \
                    AND ($2::text IS NULL OR event_kind = $2) \
                    AND ($3::bigint IS NULL OR recorded_at >= $3) \
                    AND ($4::bigint IS NULL OR recorded_at <= $4) \
                  ORDER BY seq ASC \
                  LIMIT $5",
            )
            .bind(after_seq)
            .bind(kind)
            .bind(since_ms)
            .bind(until_ms)
            .bind(fetch_limit)
            .fetch_all(&pool)
            .await
            .map_err(|_| Unavailable::new(CAPABILITY))?;

            let has_more = rows.len() > limit;
            let mut records = Vec::with_capacity(rows.len().min(limit));
            for row in rows.into_iter().take(limit) {
                let raw_seq: i64 = row.get("seq");
                let seq = u64::try_from(raw_seq)
                    .map_err(|_| row_decode_error("audit_event", "invalid_seq", CAPABILITY))?;
                let recorded_at_ms: i64 = row.get("recorded_at");
                let event_kind: String = row.get("event_kind");
                let fields_text: String = row.get("fields_text");
                let parsed_kind = AuditEventKind::parse(&event_kind).ok_or_else(|| {
                    row_decode_error("audit_event", "invalid_event_kind", CAPABILITY)
                })?;
                let fields: serde_json::Map<String, serde_json::Value> =
                    serde_json::from_str(&fields_text).map_err(|_| {
                        row_decode_error("audit_event", "invalid_fields_json", CAPABILITY)
                    })?;
                records.push(AuditRecord::from_stored(
                    seq,
                    Timestamp::from_millis(recorded_at_ms),
                    parsed_kind,
                    fields,
                ));
            }
            let next_cursor = if has_more {
                records.last().map(|record| record.seq)
            } else {
                None
            };
            Ok(AuditPage {
                records,
                next_cursor,
            })
        })
    }
}
