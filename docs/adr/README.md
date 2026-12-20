# Architecture Decision Records

An architecture decision record (ADR) explains a choice, the alternatives the team considered, and the tradeoffs it accepted. For how Persica works today, read the [system architecture](../architecture/architecture.md).

## Existing Decisions

All of these records are accepted. When a later decision changes part of an earlier one, follow the newer record for that topic. The rest of the original decision still applies.

- [0001 Keep the protocol core free of I/O and limit dependencies](0001-enforce-pure-protocol-core-and-dependency-budget.md)
- [0002 Split ports by authority and atomic operation](0002-split-driven-ports-for-least-authority-and-atomic-transitions.md)
- [0003 Use PostgreSQL with explicit migrations and a loopback guard](0003-persist-state-in-postgresql-with-explicit-migrations-and-loopback-guard.md) (partially superseded by 0016 for readiness and audit ordering)
- [0004 Implement TLS 1.3, hybrid key exchange, and HTTP/2 in Rust](0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md)
- [0005 Manage TLS modes, live reloads, and certificate renewal](0005-support-closed-tls-modes-live-reload-and-pure-rust-acme.md)
- [0006 Sign tokens and rotate signing keys](0006-sign-tokens-with-ecdsa-ed25519-and-ml-dsa-using-atomic-key-rotation.md) (partially superseded by 0017 for publication across replicas)
- [0007 Separate JWT verification by purpose and rotate refresh tokens](0007-enforce-witness-typed-jwt-verification-refresh-rotation-and-isolated-external-rsa.md)
- [0008 Bound password checks and protect sign-in and second factors](0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md) (partially superseded by 0015 for browser content security policy and passkey assets)
- [0009 Require PKCE and support pushed requests, signed client assertions, and DPoP](0009-enforce-pkce-par-private-key-jwt-and-dpop-sender-binding.md)
- [0010 Use a dedicated listener for mutual TLS](0010-terminate-mtls-on-dedicated-listener-with-exclusive-binding-and-live-reload.md)
- [0011 Federate workload identities and limit token issuance](0011-federate-cloud-workloads-with-ssrf-pinned-jwks-and-post-auth-quotas.md)
- [0012 Support client metadata, delegation, rich permissions, and stronger sign-in](0012-isolate-cimd-id-jag-rar-and-atomic-step-up-for-agentic-clients.md)
- [0013 Provide headless administration, gRPC, and reconciliation](0013-provide-headless-admin-surface-bounded-proto3-grpc-and-reconciler.md)
- [0014 Bound telemetry and run offline checks](0014-export-bounded-zero-sdk-telemetry-and-run-offline-verification-gates.md)
- [0015 Serve static assets and identify clients at consent](0015-serve-static-ui-assets-conditional-passkeys-and-anti-phishing-consent.md)
- [0016 Require a writable primary and order audit commits](0016-require-writable-postgresql-and-ordered-audit-commits.md) (partially superseded by 0017 for readiness caching)
- [0017 Coordinate signing and discovery across replicas](0017-coordinate-signing-and-discovery-through-postgresql.md)

## When a Record Is Required

Write an ADR when a change makes a durable choice in one of six areas.

1. A dependency, crate, or version floor that constrains the rest of the workspace.
2. The boundary between the pure core and an I/O adapter.
3. Storage, transport, or key handling.
4. A protocol deviation or interpretation of an ambiguous or contradictory specification.
5. A security control and its operational tradeoff.
6. A capability the project explicitly defers or changes in scope.

Use code comments or commit messages for implementation details, straightforward specification requirements, and refactors that preserve a decision.

## Record Rules

Name the file `NNNN-short-title.md` with the next four-digit number. Write one decision per record in the same change that implements it. Add a link to the [index](#existing-decisions) above.

**Leave accepted records intact.** To replace all or part of a decision, name its number and the affected topic in the new record's `Supersedes` field. Update the index so readers can find the new rule from the old entry.

## Record Template

Replace the number, title, acceptance date, and affected crates. Keep the four section headings. For a replacement, use a value such as `0016 (readiness caching)` in place of `none`.

```markdown
# NNNN Describe the Decision With an Imperative Verb

**Status:** accepted on YYYY-MM-DD
**Supersedes:** none
**Scope:** `carozo`, `persica-server`

## Decision Context

Explain the constraint that prompted the decision.

## Chosen Decision

State what the project does.

## Considered Alternatives

Explain which alternatives the project considered and why it rejected each one.

## Expected Consequences

Describe the benefits, costs, and constraints on future choices.
```

Run `cargo xtask docs` to check numbering, index links, replacement references, structure, and style.
