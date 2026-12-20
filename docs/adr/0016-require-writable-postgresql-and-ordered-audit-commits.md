# 0016 Require Writable PostgreSQL and Ordered Audit Commits

**Status:** accepted on 2026-12-20
**Supersedes:** 0003 (PostgreSQL readiness and audit ordering)
**Scope:** `persica-server`, `xtask`

## Decision Context

A PostgreSQL standby can answer a connectivity probe while it rejects writes. Persica needs writes for normal protocol operations. A separate consistency requirement applies to audit readers. PostgreSQL assigns identity values before commit, so two simultaneous writers can publish events in a different order from their sequence numbers. A reader that advances past an uncommitted event can miss that event permanently.

## Chosen Decision

Keep the bounded readiness probe and its shared cache. Require a transaction in read-write mode and a server outside recovery. Keep process liveness independent of storage.

Serialize audit appends for the same table with a transaction-level advisory lock. Each writer acquires the lock before it allocates the first identity value for a trail and holds it through commit or rollback. Readers continue to use an exclusive sequence cursor.

## Considered Alternatives

- A write on every readiness request adds database mutations and requires a writable probe target. The transaction mode and recovery state identify read-only operation without modifying data.
- A timestamp cursor has the same visibility problem as an identity cursor. Waiting a fixed interval cannot guarantee that earlier transactions have finished.
- A table lock also blocks unrelated maintenance. The advisory lock coordinates only cooperating writers.

## Expected Consequences

The readiness check detects a read-only connection after the cached result expires. It does not establish that the database role can write every table. The audit cursor tolerates gaps after rollback. Concurrent audit writers can wait for one another. All Persica replicas must use the same locking protocol. Direct inserts by other writers fall outside this ordering guarantee.
