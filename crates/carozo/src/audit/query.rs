//! Sequenced audit records and bounded audit query filters.

use serde::Serialize;
use thiserror::Error;

use crate::time::Timestamp;

use super::{AuditEvent, AuditEventKind};

/// Default number of audit records returned when a query omits a page limit.
pub const DEFAULT_AUDIT_QUERY_LIMIT: u16 = 50;

/// Maximum number of audit records returned in one bounded query page.
pub const MAX_AUDIT_QUERY_LIMIT: u16 = 200;

/// One persisted, sequenced security audit record.
///
/// # Security invariant
///
/// Constructed either directly from a typed [`AuditEvent`] or reconstructed
/// from durable storage with a validated [`AuditEventKind`]. Every field holds
/// structured domain data and zero credentials or raw request payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditRecord {
    /// Monotonic sequence number assigned by the audit sink.
    pub seq: u64,
    /// Instant at which the event was recorded, in Unix milliseconds.
    pub recorded_at_ms: i64,
    /// Stable closed event identifier.
    pub event: &'static str,
    /// Canonical JSON object carrying the typed domain fields of this event.
    pub fields: serde_json::Map<String, serde_json::Value>,
}

impl AuditRecord {
    /// Projects an [`AuditEvent`] into a sequenced [`AuditRecord`].
    #[must_use]
    pub fn from_event(seq: u64, recorded_at: Timestamp, event: &AuditEvent) -> AuditRecord {
        AuditRecord {
            seq,
            recorded_at_ms: recorded_at.as_millis(),
            event: event.kind(),
            fields: event.to_fields_map(),
        }
    }

    /// Reconstructs a persisted [`AuditRecord`] from durable storage.
    #[must_use]
    pub fn from_stored(
        seq: u64,
        recorded_at: Timestamp,
        kind: AuditEventKind,
        fields: serde_json::Map<String, serde_json::Value>,
    ) -> AuditRecord {
        AuditRecord {
            seq,
            recorded_at_ms: recorded_at.as_millis(),
            event: kind.as_str(),
            fields,
        }
    }

    /// Returns the closed [`AuditEventKind`] of this record.
    #[must_use]
    pub fn kind(&self) -> AuditEventKind {
        AuditEventKind::parse(self.event).expect("AuditRecord always holds a known AuditEventKind")
    }

    /// Returns the recording instant as a [`Timestamp`].
    #[must_use]
    pub const fn recorded_at(&self) -> Timestamp {
        Timestamp::from_millis(self.recorded_at_ms)
    }
}

/// Bounded filter parameters for [`crate::AuditSink::query`].
///
/// # Security invariant
///
/// Enforces `1 <= limit <= MAX_AUDIT_QUERY_LIMIT` and `since <= until` so no
/// caller can trigger an unbounded audit table scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditQuery {
    after_seq: Option<u64>,
    kind: Option<AuditEventKind>,
    since: Option<Timestamp>,
    until: Option<Timestamp>,
    limit: u16,
}

impl AuditQuery {
    /// Creates a validated bounded audit query.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AuditQueryError`] when `limit` is outside
    /// `1..=MAX_AUDIT_QUERY_LIMIT` or when `since > until`.
    pub fn new(
        after_seq: Option<u64>,
        kind: Option<AuditEventKind>,
        since: Option<Timestamp>,
        until: Option<Timestamp>,
        limit: u16,
    ) -> Result<AuditQuery, AuditQueryError> {
        if limit == 0 || limit > MAX_AUDIT_QUERY_LIMIT {
            return Err(AuditQueryError::LimitOutOfRange);
        }
        if let (Some(from), Some(to)) = (since, until)
            && from.as_millis() > to.as_millis()
        {
            return Err(AuditQueryError::InvertedTimeRange);
        }
        Ok(AuditQuery {
            after_seq,
            kind,
            since,
            until,
            limit,
        })
    }

    /// Returns the exclusive sequence cursor, when provided.
    #[must_use]
    pub const fn after_seq(&self) -> Option<u64> {
        self.after_seq
    }

    /// Returns the event-kind filter, when provided.
    #[must_use]
    pub const fn kind(&self) -> Option<AuditEventKind> {
        self.kind
    }

    /// Returns the inclusive lower timestamp bound, when provided.
    #[must_use]
    pub const fn since(&self) -> Option<Timestamp> {
        self.since
    }

    /// Returns the inclusive upper timestamp bound, when provided.
    #[must_use]
    pub const fn until(&self) -> Option<Timestamp> {
        self.until
    }

    /// Returns the maximum number of records requested in this page.
    #[must_use]
    pub const fn limit(&self) -> u16 {
        self.limit
    }
}

impl Default for AuditQuery {
    fn default() -> AuditQuery {
        AuditQuery {
            after_seq: None,
            kind: None,
            since: None,
            until: None,
            limit: DEFAULT_AUDIT_QUERY_LIMIT,
        }
    }
}

/// The reason an [`AuditQuery`] was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum AuditQueryError {
    /// Requested page size is zero or exceeds [`MAX_AUDIT_QUERY_LIMIT`].
    #[error("audit query limit must be between 1 and 200")]
    LimitOutOfRange,
    /// `since` is later than `until`.
    #[error("audit query since timestamp cannot exceed until timestamp")]
    InvertedTimeRange,
}

/// One bounded page of persisted audit records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditPage {
    /// Matching records ordered by ascending `seq`.
    pub records: Vec<AuditRecord>,
    /// Exclusive cursor (`after_seq`) to fetch the next page when more records exist.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<u64>,
}
