# 0003 Persist State in PostgreSQL with Explicit Migrations and Loopback Guard

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `persica-server`

## Decision Context

Multi-replica deployments of `persica` require durable, strongly consistent storage for sessions, authorization grants, refresh-token families, replay caches, ACME state, audit trails, and registered entities without introducing C TLS libraries into the binary. Running implicit migrations on server startup risks uncontrolled schema drift during rolling upgrades, while cleartext database links across untrusted networks expose password verifiers, hashed tokens, and encrypted ACME keys.

## Chosen Decision

`persica-server` persists runtime and administrative state in PostgreSQL through `sqlx 0.9.1` compiled with `tls-none`, avoiding duplicate TLS stacks and OpenSSL dependencies. Operators apply the 12 embedded SQL migrations explicitly with `persica migrate`, which pins the database to one trust domain through the single-row `instance.issuer` table; server startup asserts `EXPECTED_SCHEMA_VERSION = 12` and matching issuer identity before accepting traffic.

Atomic port transitions execute inside PostgreSQL using `SELECT ... FOR UPDATE` row locks, single-statement `DELETE ... RETURNING` consumption for single-use handles and codes, and atomic upserts, while `AuditSink` writes immutable rows to the append-only `audit_event` table. The `/readyz` probe executes a bounded live `SELECT 1` database check while reporting startup-cached signing readiness so readiness polling never acts as a signing oracle. At startup, `persica` refuses any non-loopback cleartext TCP `PERSICA_DATABASE_URL` unless the operator sets `store.allow_insecure_tcp = true`, pairing cleanly with local Unix sockets or a Kubernetes `pg-tls-sidecar` mTLS tunnel.

## Considered Alternatives

- **Enabling `sqlx` native TLS (`tls-rustls` or `tls-native-tls`):** Terminating database TLS inside `sqlx` removes the sidecar requirement for remote PostgreSQL hosts, but this feature pulls either OpenSSL (C code) or conflicting `rustls` provider features that bypass `persica-tls` hybrid post-quantum policy.
- **Automatic schema migration at server startup:** Running migrations inside `persica serve` simplifies single-node startup, but concurrent replicas during rolling deployments can race on DDL locks and leave uncoordinated schema changes.
- **Live signing probes on `/readyz`:** Signing a canary payload on every readiness check verifies HSM or file-key liveness continuously, but exposing an unauthenticated signing trigger creates a CPU denial-of-service vector and oracle surface.
- **Embedded SQLite for production HA:** Supporting SQLite lowers single-host setup effort, but single-writer locking cannot satisfy multi-replica atomic compare-and-swap transitions without external consensus.

## Expected Consequences

Multi-replica `persica` deployments achieve strict single-use token semantics, append-only audit durability, and predictable upgrade sequencing while keeping the binary free of C TLS libraries. Operators must run `persica migrate` as an explicit release step and terminate database transport encryption through a loopback sidecar (such as `pg-tls-sidecar`) or Unix domain socket when connecting to remote PostgreSQL instances. Direct in-driver database TLS and implicit startup DDL mutations remain closed until a pure-Rust `sqlx` hook integrates cleanly with `persica-tls`.
