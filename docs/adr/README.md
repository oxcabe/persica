# Architecture Decision Records

This directory holds the durable architectural decisions that shape `persica` and `carozo`. Each record is concise, numbered sequentially, and permanent once accepted.

Every record answers four questions: what constraint forced the decision, what was chosen, what alternatives were rejected and why, and what tradeoffs follow. A record that requires multiple pages to explain usually combines two separate decisions.

## Record Rules

Follow these rules when creating or updating architecture decision records:

- Write one durable decision per record in a file named `NNNN-short-title.md` with a sequential four-digit identifier that never repeats.
- Treat accepted records as immutable. Never edit an accepted record to change past reasoning; instead, publish a new record that names the old identifier in its `Supersedes` field.
- Write each record in the same change that implements the decision so the reasoning stays attached to the code.
- Keep superseded records in the repository so future contributors can see why earlier alternatives lost.

## When a Record Is Required

Write a record only for a durable architectural decision in one of the following six categories:

- A dependency, a crate, or a version floor that constrains the rest of the workspace.
- A boundary between the pure protocol core (`carozo` and `carozo-crypto`) and an IO adapter.
- A storage, transport, or key-handling choice.
- A protocol deviation or interpretation where a specification is ambiguous, contradictory, or overridden.
- A security control and the operational tradeoff that the control introduces.
- A capability that the project explicitly defers or re-scopes.

Do not write an architecture decision record for implementation details, struct field counts, uncontroversial RFC mandates, local helper renames, or code-review refactors. Record those details in code comments and commit messages instead.

## Record Template

Every architecture decision record uses the following structure:

```markdown
# 0016 Short Title in the Imperative

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `carozo`, `persica-server`

## Decision Context

State the technical constraint or tension that forced a decision.

## Chosen Decision

State what was chosen in clear, direct prose.

## Considered Alternatives

List each alternative that was evaluated and the specific reason it lost.

## Expected Consequences

State what becomes easier, what becomes harder, and which options remain closed.
```

## Existing Decisions

The `cargo xtask docs` gate verifies sequential numbering, exact index bijection, valid `Supersedes` targets, Red Hat style rules, and strict four-section template conformance across every record in this directory. System-wide design context lives in [System Architecture](../architecture/architecture.md), [Ports and Adapters](../architecture/ports-and-adapters.md), and [Dependencies Reference](../reference/dependencies.md).

The following table indexes every architecture decision record in numerical order.

| ID | Decision | Status | Scope |
| --- | --- | --- | --- |
| [0001](0001-enforce-pure-protocol-core-and-dependency-budget.md) | Enforce pure protocol core and dependency budget | Accepted | `carozo`, `carozo-crypto`, `xtask` |
| [0002](0002-split-driven-ports-for-least-authority-and-atomic-transitions.md) | Split driven ports for least authority and atomic transitions | Accepted | `carozo`, `persica-server`, `persica-testkit` |
| [0003](0003-persist-state-in-postgresql-with-explicit-migrations-and-loopback-guard.md) | Persist state in PostgreSQL with explicit migrations and loopback guard | Accepted (partially superseded by 0016) | `persica-server` |
| [0004](0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md) | Implement pure-Rust TLS 1.3 hybrid PQC and HTTP/2 transport | Accepted | `persica-tls`, `persica-server` |
| [0005](0005-support-closed-tls-modes-live-reload-and-pure-rust-acme.md) | Support closed TLS modes, live reload, and pure-Rust ACME | Accepted | `persica-server`, `persica-tls` |
| [0006](0006-sign-tokens-with-ecdsa-ed25519-and-ml-dsa-using-atomic-key-rotation.md) | Sign tokens with ECDSA, Ed25519, and ML-DSA using atomic key rotation | Accepted | `carozo`, `carozo-crypto`, `persica-server` |
| [0007](0007-enforce-witness-typed-jwt-verification-refresh-rotation-and-isolated-external-rsa.md) | Enforce witness-typed JWT verification, refresh rotation, and isolated external RSA | Accepted | `carozo`, `carozo-crypto` |
| [0008](0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md) | Harden browser sign-in, Argon2id pool, MFA, and escaping boundaries | Accepted (partially superseded by 0015) | `carozo`, `persica-server` |
| [0009](0009-enforce-pkce-par-private-key-jwt-and-dpop-sender-binding.md) | Enforce PKCE, PAR, `private_key_jwt`, and DPoP sender binding | Accepted | `carozo`, `persica-server` |
| [0010](0010-terminate-mtls-on-dedicated-listener-with-exclusive-binding-and-live-reload.md) | Terminate mTLS on dedicated listener with exclusive binding and live reload | Accepted | `persica-server`, `carozo` |
| [0011](0011-federate-cloud-workloads-with-ssrf-pinned-jwks-and-post-auth-quotas.md) | Federate cloud workloads with SSRF-pinned JWKS and post-auth quotas | Accepted | `carozo`, `persica-server` |
| [0012](0012-isolate-cimd-id-jag-rar-and-atomic-step-up-for-agentic-clients.md) | Isolate CIMD, ID-JAG, RAR, and atomic step-up for agentic clients | Accepted | `carozo`, `persica-server` |
| [0013](0013-provide-headless-admin-surface-bounded-proto3-grpc-and-reconciler.md) | Provide headless admin surface, bounded Proto3 gRPC, and reconciler | Accepted | `persica-server` |
| [0014](0014-export-bounded-zero-sdk-telemetry-and-run-offline-verification-gates.md) | Export bounded zero-SDK telemetry and run offline verification gates | Accepted | `persica-server`, `persica-testkit`, `xtask` |
| [0015](0015-serve-static-ui-assets-conditional-passkeys-and-anti-phishing-consent.md) | Serve static UI assets, conditional passkeys, and anti-phishing consent | Accepted | `carozo`, `persica-server` |
| [0016](0016-require-writable-postgresql-and-ordered-audit-commits.md) | Require writable PostgreSQL and ordered audit commits | Accepted | `persica-server`, `xtask` |
| [0017](0017-coordinate-signing-and-discovery-through-postgresql.md) | Coordinate signing and discovery through PostgreSQL | Accepted | `persica-server` |
