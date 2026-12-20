# 0002 Split Driven Ports for Least Authority and Atomic Transitions

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `carozo`, `persica-server`, `persica-testkit`

## Decision Context

Coarse repository traits grant read-only protocol flows write access to unrelated aggregates, encourage callers to pass database transaction handles across domain boundaries, and permit storage adapters to read ambient clocks. As the protocol surface expanded across browser sign-in, token exchange, MFA, passkeys, workload federation, and administrative operations, monolithic `Sessions`, `Grants`, and directory traits accumulated unrelated responsibilities and weakened static authority guarantees.

## Chosen Decision

`carozo::port` partitions external capabilities into 23 narrow, technology-free driven traits: `Signer`, `KeyDirectory`, `RandomSource`, `ClientLookup`, `ClientMetadataResolver`, `ClientAdmin`, `PrincipalLookup`, `CredentialStore`, `TotpStore`, `PasskeyStore`, `PrincipalAdmin`, `AuditSink`, `CredentialCheck`, `Sessions`, `ChallengeStore`, `ParStore`, `AttemptLimiter`, `Grants`, `TrustedIssuers`, `TrustedIssuerAdmin`, `ExternalKeyDirectory`, `QuotaLimiter`, and `ReplayStore`. Every driving port receives a dedicated `Copy` capability context holding only the borrowed trait references required for that operation, as detailed in [Ports and Adapters](../architecture/ports-and-adapters.md).

Each state-mutating method represents one atomic aggregate transition, accepts an explicit `Timestamp` whenever expiry or rate windows apply, and exposes zero transaction handles or storage-engine types. Every driven trait has a shared async conformance suite in `persica-testkit` that runs on a real async runtime against both in-memory and PostgreSQL adapters.

## Considered Alternatives

- **Single `Store` super-trait per backend:** Grouping all persistence operations into one trait reduces boilerplate in `persica-server`, but this structure grants every token or authorization handler administrative mutation authority over clients, principals, and trusted issuers.
- **Explicit `UnitOfWork` or transaction handles in `carozo`:** Passing a database transaction token into core handlers enables multi-aggregate transactions from protocol code, but this design leaks persistence concurrency models into `carozo` and complicates adapter conformance tests.
- **In-adapter wall-clock reads:** Allowing storage implementations to call `SystemTime::now()` removes `Timestamp` parameters from trait signatures, but this approach prevents deterministic expiry, clock-skew, and lockout testing across backends.
- **Polling port futures with `Waker::noop()`:** Driving async port tests without an executor avoids runtime setup in unit tests, but this technique fails on real IO-backed adapters such as PostgreSQL pools.

## Expected Consequences

Static types enforce least authority at every protocol entry point, so a public token handler cannot invoke `ClientAdmin` or `PrincipalAdmin`, and new storage backends inherit executable behavioral verification from `persica-testkit`. Adding a new protocol capability requires checking the three port existence criteria in [Ports and Adapters](../architecture/ports-and-adapters.md), designing single-aggregate atomic transitions aligned with [Domain Model](../architecture/domain-model.md), and wiring explicit conformance tests across every adapter implementation. Multi-aggregate transactions orchestrated from `carozo` remain closed.
