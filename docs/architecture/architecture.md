# System Architecture

How can one replica start a sign-in and another finish it? How can the second replica verify a token after the first has switched signing keys? Both questions turn on the same distinction. PostgreSQL holds shared decisions and public key information. Each process runs the protocol and holds its own private signing material.

Follow [a browser sign-in](#a-browser-sign-in), [a key change across replicas](#key-management-model), or [a request through the Rust crates](#building-block-structure). For a running example, [start two replicas](../how-to/deploy-with-postgresql.md).

## System Purpose and Quality Goals

Persica issues tokens to applications and workloads. A person can sign in once and approve access for several applications. A service can act on its own behalf or present evidence of identity from a trusted issuer.

Three goals guide design choices, in priority order.

1. **Prevent mistakes.** Give an ID token and an access token distinct types. Require the store to decide which of two requests can use the same code.
2. **Make decisions reviewable.** Keep protocol rules in a core that can run with a fixed time, controlled randomness, and test stores. Return security events alongside the result.
3. **Make failures visible.** A process can answer requests while it cannot safely issue tokens. Report liveness and readiness separately.

## Architectural Constraints

Each process serves one HTTPS issuer. Separate issuers need separate processes and stores. The browser interface covers end-user authentication and consent. Operators administer Persica through the [CLI](../reference/cli.md) and a separate [administrative API](../reference/admin-api.md).

All workspace crates forbid `unsafe` Rust in their own code. The [dependency policy](../reference/dependencies.md) keeps system I/O out of the protocol libraries and limits native dependencies in the server. These checks cover specific source patterns and dependency graphs. See the [security policy](../../SECURITY.md) for the limits of that evidence.

## System Context and Scope

A client directs a browser to Persica or contacts Persica itself. An application uses an ID token to establish who signed in. A resource server uses an access token to decide whether to allow an operation. It must check the intended audience and permissions even when it trusts the issuer.

[Persica's listeners](../../crates/persica-server/src/server.rs) separate callers with different credentials. All three serve HTTP/2 over TLS 1.3.

- **Public listener.** Browsers and clients use the [protocol endpoints](../reference/http-endpoints.md). Applications and resource servers read discovery metadata and verification keys here.
- **Optional mutual TLS listener.** A workload presents a client certificate on a dedicated socket. This keeps certificate prompts out of ordinary browser sign-in.
- **Optional administrative listener.** Operators manage registrations and keys, read audit records, and collect metrics. The same bearer token authorizes all these operations.

Persica also acts as a client. It can fetch [external keys or client metadata](threat-model.md#outbound-connections), request a TLS certificate from a certificate authority, and export [traces](../reference/observability.md#opentelemetry-traces). Each destination has its own trust requirements.

See [OpenID Connect compatibility](../reference/conformance-profile.md) before choosing a client. Persica omits RSA signing, enterprise directory synchronization, and SAML federation.

## Architectural Solution Strategy

The server translates between network requests and domain operations. The core decides which operation to request from a store. The store decides whether the change can still commit in the presence of other requests.

For example, the core can ask to consume an authorization code. A separate lookup followed by a write would let two replicas observe the same unused code. The [grant port](domain-model.md#why-grant-is-one-aggregate) requires a single consume operation. An in-memory implementation can use a lock and a PostgreSQL implementation can use a transaction. The core needs neither mechanism in its interface.

## Building Block Structure

The arrows show **direct workspace dependencies of the server build**. Follow an arrow from a crate to a crate it imports. The graph excludes tests, build tools, and third-party packages.

```mermaid
flowchart TD
    Server["persica-server"] --> Core["carozo"]
    Server --> Crypto["carozo-crypto"]
    Server --> TLS["persica-tls"]
    Core --> Crypto
```

The server depends on the core even when the core calls back into a server adapter.

- [`persica-server`](../../crates/persica-server/README.md) assembles the binary, listeners, handlers, and storage adapters. [`persica-tls`](../../crates/persica-tls/src/lib.rs) supplies the TLS provider.
- [`carozo`](../../crates/carozo/README.md) owns domain types, protocol decisions, token encoding, and the traits that describe its external capabilities. [`carozo-crypto`](../../crates/carozo-crypto/README.md) supplies operations such as signature verification and password hashing.
- [`persica-testkit`](../../crates/persica-testkit/README.md) exercises the adapters and the running server. [`xtask`](../../crates/xtask/src/main.rs) runs workspace checks and orchestrates the suites. [Choose a check](../how-to/verify-and-rollback.md#selecting-the-checks-to-repeat) or run `cargo xtask --help`. The [workspace dependency map](../reference/dependencies.md) includes these tools.

At startup, [composition](../../crates/persica-server/src/composition.rs) selects the adapters. Each handler passes the core a [capability context](ports-and-adapters.md) for one operation. Sign-in can ask for a password check. Consent can ask for a grant. Neither operation needs access to a listening socket.

## Runtime Interaction Scenarios

The first example follows an ordinary request. The next two change what the client must prove and what happens if requests overlap.

### A Browser Sign-In

River opens a calendar application in a new browser session. The app is a registered public client. It requests the `openid` scope and uses Proof Key for Code Exchange (PKCE).

1. **The app starts the request.** It keeps a fresh verifier, sends its `S256` challenge, and saves `state` and `nonce`. The browser takes the [authorization request](../reference/http-endpoints.md#authorization-request-processing) to replica A.
2. **Replica A displays sign-in.** The [handler](../../crates/persica-server/src/authorize.rs) parses the request. [`begin_parsed`](../../crates/carozo/src/authorize/mod.rs) checks the client, redirect, and permissions. With no live session, it parks the request in the shared store. The browser gets a form and a cookie that ties the submission to the request.
3. **Replica B receives the form.** The handler checks the cookie against the form handle. [`submit`](../../crates/carozo/src/signin.rs) checks River's credentials. On success, one [admission operation](domain-model.md#aggregate-state-lifecycles) consumes the sign-in handle, creates a session, and parks the request for consent. The browser gets a fresh handle.
4. **River approves.** [`decide`](../../crates/carozo/src/authorize/consent.rs) consumes the consent request and checks the current client policy. The store records a grant and a digest of a new code. The browser carries the code back to the registered callback. If River declines, the app receives `access_denied`.
5. **The app exchanges the code.** It checks `state` and `iss`, then sends the code and original verifier to the token endpoint. [`exchange`](../../crates/carozo/src/token/mod.rs) consumes the code, checks the verifier and grant, and arranges signing and storage. The app [validates the ID token](../how-to/connect-a-web-app.md), including the nonce, before opening its own session.

The Persica session, the application's session, and the grant have separate lifetimes. Ending the browser session at the issuer leaves the application responsible for its own session. [Revoking a token](../how-to/revoke-and-introspect-tokens.md) changes the grant.

### Adding Proof of Possession

The same app can [push the request](../how-to/push-authorization-requests.md) over a direct connection before redirecting the browser. The browser then carries a client ID and a single-use reference. The server retrieves the parameters for that client.

With Demonstrating Proof of Possession (DPoP), the app can also bind the code to a key. At the token endpoint it signs a proof. A nonce challenge leaves the code available for a fresh proof. A successful response binds the access token to the proof key. The [resource server](../how-to/verify-dpop-requests.md) must check a new proof for the actual API request.

### Concurrent Redemption and Refresh

If two calls redeem the same code, at most one consumes it. If the store reports that a caller already used the code, the core requests revocation in a separate operation. A failed verifier check also leaves the code spent.

A refresh rotates the token and records the successor in one operation. Reusing an old refresh token can revoke the grant inside that operation. Even a caller that received a successful response can find the new token inactive. [Grant transitions](domain-model.md#why-grant-is-one-aggregate) explain why clients must serialize refreshes.

## Deployment Topology and Infrastructure

A single process can keep its state in memory. Restarting it discards sessions, grants, and runtime changes. Two independent processes in this mode cannot complete the sign-in above.

With PostgreSQL, replicas share one writable primary. The issuer binding prevents a replica configured for a different issuer from joining the store. A load balancer can route successive requests to different replicas. Each replica still has its own configuration, connections, caches, and [local limits](../reference/runtime-limits.md).

The server's database driver has no built-in TLS. The [local deployment](../how-to/deploy-with-postgresql.md) uses a Unix socket. The [Kubernetes deployment](../how-to/deploy-on-kubernetes.md) uses a local proxy for the protected connection to PostgreSQL. In both cases an operator applies [migrations](../../crates/persica-server/migrations/) before serving traffic.

### Key Management Model

Suppose replica A and replica B sign with `current`. Every replica needs the same private files for the active and staged keys. PostgreSQL records the public keys, their status, and a revision. The first writer seeds an empty store. Later startups join the committed publication.

1. **A stages `next`.** The operator has installed the file on A but missed B. A commits the new publication. Its JSON Web Key Set (JWKS) now contains both public keys. It still signs with `current`.
2. **B detects the change.** On a readiness check B sees a new revision and tries to load `next`. The file is missing. B stays live, returns `503` on `/readyz`, and refuses requests that need the current keys. The database never sends B a private key.
3. **B catches up.** The operator restores the matching file on B. The next successful refresh installs the new snapshot. The operator checks readiness and compares both public key sets before promotion.
4. **A promotes `next`.** New signing requests use `next`. A request already admitted with `current` can finish with its original signer. The old public key remains available until its retention deadline allows retirement.

```mermaid
stateDiagram-v2
    [*] --> Active : First signer
    [*] --> Staged : Publish
    Staged --> Active : Promote
    Staged --> Retired : Withdraw
    Active --> VerifyOnly : Replace
    VerifyOnly --> Retired : After deadline
```

In PostgreSQL, a verification-only key cannot resume signing. Recovery after promotion requires another staged key. The [domain model](domain-model.md#signing-key-publication) explains how the pure key ring differs and how competing writers resolve conflicts. The [rotation guide](../how-to/rotate-signing-keys.md) covers the operating procedure.

### Discovery Across Replicas

A registry edit can add a scope to discovery even when the signing keys stay the same. The [publication code](../../crates/persica-server/src/service/publication.rs) checks a separate client revision. It reads the registry again when that revision changes, renders the documents, then rechecks both revisions before installing the result.

If the revisions keep changing during three attempts, the request fails. The next request can retry. If the primary becomes unreachable, discovery and the JWKS return `503`. Applications can still verify tokens against previously cached keys while those keys remain usable.

## Crosscutting Architectural Concepts

A request can change durable state and still fail to deliver a result. Three boundaries matter when tracing such a failure.

### Decisions and Faults

A use case that returns `Result<Decision<T>, Fault>` separates capability failures from protocol responses. A store failure can produce `Err(Fault::Unavailable(_))`. The handler keeps the diagnostic internal and sends a server error.

With `Ok(decision)`, the handler processes the audit trail and examines the outcome. **`Granted` alone never establishes that a user signed in.** For example, `Outcome::Granted(SigninOutcome::Refused)` tells the handler to display a refusal. See [domain security events](domain-model.md#domain-security-events).

### Persistence and Audit

A single store operation can commit before a later step fails. For example, [deleting a principal](domain-model.md#principal-deletion) removes the account before the server finishes clearing sessions and grants.

The [audit adapter](ports-and-adapters.md#the-audit-trail-contract) writes events separately. PostgreSQL orders appends so that readers can advance a sequence cursor safely. A failed append leaves the original response intact. Operators need [structured logs](../reference/observability.md#security-audit-events) as well as the database when investigating a gap.

### Verification and Revocation

A valid signature ties the token to a trusted signing key. It cannot tell a verifier whether the grant still exists. Introspection checks the current state. An offline verifier can accept a revoked token until it expires. Choose the [revocation latency](../reference/http-endpoints.md#revocation-latency-contract) that the protected operation can tolerate.

## Recorded Architecture Decisions

The [decision index](../adr/README.md) preserves the reasoning behind durable choices. For the scenarios above, start with the decisions on [atomic transitions](../adr/0002-split-driven-ports-for-least-authority-and-atomic-transitions.md), [audit ordering](../adr/0016-require-writable-postgresql-and-ordered-audit-commits.md), and [publication across replicas](../adr/0017-coordinate-signing-and-discovery-through-postgresql.md).

## Quality Requirements and Performance Targets

[Shared conformance tests](../../crates/persica-testkit/src/conformance/) check the same operation against different adapters. [Replica tests](../../crates/persica-server/tests/e2e_persistence_pg/replicas.rs) exercise publication and recovery. The [load runner](../../crates/persica-testkit/src/bin/load-test.rs) checks request latency, startup, memory, verification throughput, and audit delivery.

**The recorded runs missed some targets.** Read the [benchmark results](../reference/benchmarks.md) for the machines, workloads, and outliers. These are engineering targets for `cargo xtask load --enforce-targets`. They do not predict capacity on a different deployment.

| Measurement | Target |
| --- | --- |
| Token issuance and pushed requests | p50 under 3 ms and p99 under 15 ms |
| ES256 verifications per second on one thread | Over 1,000 |
| Ed25519 verifications per second on one thread | Over 5,000 |
| Mean handler time for a cached in-memory JWKS | Under 100 µs |
| Resident memory at rest | Under 50 MB |
| Additional memory per idle connection | Under 64 KB |
| Each launch to first successful readiness check | Under 500 ms |

The latency targets cover refresh rotation in both storage modes, plus client credentials and pushed authorization requests with PostgreSQL. Measurements include audit work. Each measured PostgreSQL request must produce the expected event, with no audit sink errors.

## Technical Risks and Open Questions

**Persica 0.1.0 is for evaluation only.** An independent audit, OpenID certification, and repeatable performance results remain outstanding.

- **Availability depends on the primary.** A database outage can prevent key-dependent requests even when each replica has a local copy. [Failure analysis](../reference/failure-analysis.md) distinguishes database access from signing problems.
- **Replica configuration can diverge.** Changing a database record does not distribute a private file, replace a trust bundle, or reset a local rate counter. Check [state and reloads](../reference/state-and-reloads.md) before planning a rollout.
- **The workspace maintains its TLS provider.** Changes require [interoperability checks](../how-to/verify-and-rollback.md#selecting-the-checks-to-repeat) as well as local tests. The [threat model](threat-model.md) describes the remaining trust assumptions.

## Domain and Technical Glossary

Use the [domain model](domain-model.md#core-domain-terms) for actors, permissions, and grants. These terms describe how the server implements them.

- A **port** describes a capability the core needs. An **adapter** supplies it or calls a core operation.
- A **replica** is one server process for an issuer. It can serve the same issuer as other processes.
- A **publication** combines the public signing keys and discovery metadata a replica can serve. A **revision** is a number that tells the replica which shared state changed.
- A **snapshot** is the local view a request uses, including its signing and verification capabilities when needed.
