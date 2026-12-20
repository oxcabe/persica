//! Bounded in-memory append-only [`carozo::AuditSink`].
//!
//! # Security Invariant
//!
//! Assigns strictly increasing sequence numbers starting at `1` inside one lock
//! acquisition, preserves trail event order, enforces [`MAX_AUDIT_RECORDS`]
//! ring-buffer capacity so audit traffic cannot exhaust memory, and answers
//! strictly bounded queries.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};

use carozo::{AuditPage, AuditQuery, AuditRecord, AuditSink, AuditTrail, PortFuture, Timestamp};

/// Maximum number of audit records retained in memory by [`MemoryAuditSink`].
pub const MAX_AUDIT_RECORDS: usize = 16_384;

/// Synchronized state behind [`MemoryAuditSink`].
struct State {
    next_seq: u64,
    records: VecDeque<AuditRecord>,
}

/// An in-memory append-only ring-buffer implementation of [`AuditSink`].
///
/// # Security Invariant
///
/// Never mutates or deletes individual records; only drops the oldest entries
/// when capacity reaches [`MAX_AUDIT_RECORDS`]. Every query returns a bounded
/// page ordered ascending by sequence number.
pub struct MemoryAuditSink {
    capacity: usize,
    state: Mutex<State>,
}

impl MemoryAuditSink {
    /// Creates an empty audit sink retaining up to [`MAX_AUDIT_RECORDS`] entries.
    #[must_use]
    pub fn new() -> MemoryAuditSink {
        MemoryAuditSink::with_capacity(MAX_AUDIT_RECORDS)
    }

    /// Creates an empty audit sink with an explicit positive record capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> MemoryAuditSink {
        MemoryAuditSink {
            capacity: capacity.max(1),
            state: Mutex::new(State {
                next_seq: 1,
                records: VecDeque::new(),
            }),
        }
    }

    /// Returns the number of records currently retained in the ring buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().records.len()
    }

    /// Reports whether the ring buffer currently holds zero records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().records.is_empty()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for MemoryAuditSink {
    fn default() -> MemoryAuditSink {
        MemoryAuditSink::new()
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, recorded_at: Timestamp, trail: AuditTrail) -> PortFuture<'_, ()> {
        Box::pin(async move {
            if !trail.is_empty() {
                let mut state = self.lock();
                for event in trail.events() {
                    let seq = state.next_seq;
                    state.next_seq = state.next_seq.saturating_add(1);
                    let record = AuditRecord::from_event(seq, recorded_at, event);
                    if state.records.len() >= self.capacity {
                        state.records.pop_front();
                    }
                    state.records.push_back(record);
                }
            }
            Ok(())
        })
    }

    fn query(&self, query: AuditQuery) -> PortFuture<'_, AuditPage> {
        Box::pin(async move {
            let state = self.lock();
            let limit = usize::from(query.limit());
            let mut matched: Vec<AuditRecord> = state
                .records
                .iter()
                .filter(|record| {
                    if let Some(after) = query.after_seq()
                        && record.seq <= after
                    {
                        return false;
                    }
                    if let Some(kind) = query.kind()
                        && record.kind() != kind
                    {
                        return false;
                    }
                    if let Some(since) = query.since()
                        && record.recorded_at_ms < since.as_millis()
                    {
                        return false;
                    }
                    if let Some(until) = query.until()
                        && record.recorded_at_ms > until.as_millis()
                    {
                        return false;
                    }
                    true
                })
                .take(limit + 1)
                .cloned()
                .collect();

            let has_more = matched.len() > limit;
            if has_more {
                matched.truncate(limit);
            }
            let next_cursor = if has_more {
                matched.last().map(|record| record.seq)
            } else {
                None
            };
            Ok(AuditPage {
                records: matched,
                next_cursor,
            })
        })
    }
}
