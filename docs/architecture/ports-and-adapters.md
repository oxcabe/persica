# Ports and Adapters

The password checker can be busy even when a password is correct. Which component decides how long to wait, and which decides what the browser sees?

The [server adapter](../../crates/persica-server/src/credential_check.rs) limits concurrent checks and waits for a permit. If the wait expires, it returns `Verdict::Busy` without starting a comparison. The [core sign-in use case](../../crates/carozo/src/signin.rs) sets a retry delay in `SigninOutcome::Busy` and adds a security event to the audit trail. The [request handler](../../crates/persica-server/src/authorize.rs) records the event and sends HTTP `429` with `Retry-After`.

This division lets contributors change the worker pool, the sign-in policy, or the response format independently. Start with the [port existence tests](#when-a-port-exists) when proposing a new boundary. Use the [capability map](#driven-port-catalogue) to find an existing one.

## When a Port Exists

A port must pass **at least one** of three tests.

1. **The compiler must prevent a dependency.** `carozo` needs random bytes but cannot depend on an operating system entropy source. It defines `RandomSource` and accepts an implementation from the caller.
2. **A second implementation ships.** Both `MemorySessions` and `PostgresStore` implement `Sessions`. Each must preserve the same admission rule under concurrent submissions.
3. **The decision is reversible without touching callers.** `CredentialCheck` hides how the server schedules expensive comparisons. The use case can keep handling the same verdicts if scheduling changes.

Require a current use case for each method. A possible future backend alone cannot justify a new trait. See [ADR 0002](../adr/0002-split-driven-ports-for-least-authority-and-atomic-transitions.md) for the reasoning behind splitting capabilities.

## Driving Ports and Driven Ports

A **driving port** is an operation that an adapter calls to run a use case, such as `carozo::submit`. A **driven port** is a capability that the core can call, such as `CredentialCheck`. The core declares the trait. The server implements it. This keeps the Rust dependency pointing from `persica-server` to `carozo` even when a call goes in the opposite direction.

```mermaid
flowchart TD
    Handler["Sign-in handler"]
    Core["carozo"]
    Checker["Password checker"]
    Handler -->|submit| Core
    Core -->|check| Checker
    Checker -->|Busy| Core
    Core -->|Decision| Handler
```

The arrows show calls and return values for a busy checker. The handler gets a decision from the core. Only the server knows about worker permits and HTTP responses.

### Implemented Driving Ports

The server [assembles shared adapters](../../crates/persica-server/src/composition.rs) and lends each use case a [capability context](../../crates/carozo/src/caps.rs). These `Copy` structs carry references and small values. Copying a context shares the same underlying adapters. The server samples time and passes `Timestamp` by value.

Compare the authority available at three points in a browser flow.

- **Sign-in** uses `SigninCaps`. The core can resolve a principal, retrieve a verifier, check credentials, update attempts and factors, and admit a session. It has no grant creation capability.
- **Consent inspection** uses `ConsentInspectCaps`. [`inspect_consent`](../../crates/carozo/src/authorize/consent.rs) gets the time, issuer, and `Sessions`. It calls `lookup` and `parked_consent` to check that the live session and request have the same principal. These calls leave both records unchanged. The `Sessions` trait also exposes mutations, so tests must protect this read-only behavior.
- **Consent submission** uses `ConsentCaps`. [`decide`](../../crates/carozo/src/authorize/consent.rs) can consume a handle, check current client policy, and create a grant. It cannot retrieve a password verifier.

Other operations follow the same principle. [`exchange`](../../crates/carozo/src/token/mod.rs) derives `CoreTokenCaps` from `TokenCaps` for flows that need no federation lookup. Client authentication takes a narrower `ClientAuthCaps` without signing or grant authority. [`AdminControl`](../../crates/persica-server/src/admin_control/mod.rs) adapts [administrative requests](../reference/admin-api.md) from both HTTP and [gRPC](../../proto/persica/admin/v1/admin.proto) to the same core operations for managing registrations.

See the [public entry points](../../crates/carozo/src/lib.rs) for signatures and the [crate guide](../../crates/carozo/README.md) for examples.

## Interface Rules

Write the contract before the adapter. State the security invariant in the method documentation so a reviewer can tell which concurrent outcomes are legal.

1. **Name the capability in domain terms.** Use owned inputs such as `ClientId` and `SessionHash`. Keep driver types, database engines, wire formats, headers, and vendor names out of port signatures and comments.
2. **Keep authority narrow.** Grant access to `ClientLookup` when the caller only needs to find a registration. Reserve `ClientAdmin` for administrative use. Key each read or bound its results.
3. **Represent expected results explicitly.** `ClientLookup::find` can return `Ok(None)` for an unknown identifier. Redemption needs a richer result to distinguish an unknown code from a consumed one. Reserve `Err(Unavailable)` for failures of the capability.
4. **Define one method per atomic aggregate transition.** Put all checks and changes that must commit together inside that operation. Keep locks, transactions, and retries inside the adapter when they implement that guarantee. Never pass a transaction handle through a port.

For example, `Sessions::admit` takes one `AdmissionRequest`. Splitting it into a handle lookup, a session insert, and a consent write would let two submissions use the same handle. The method checks the step and the required strength and commits the [admission result](domain-model.md#aggregate-state-lifecycles) atomically.

A workflow that spans several ports has different guarantees. [Deleting a principal](domain-model.md#principal-deletion) and [suspending a client](domain-model.md#client-suspension) rely on ordered, repeatable cleanup. Sharing a physical store does not combine the calls into a transaction.

### Erased Async Future Shape

Every [driven trait](../../crates/carozo/src/port.rs) requires `Send + Sync`, and each method takes `&self`. The server can share a handle between tasks and call methods through `&dyn ClientLookup` or another trait object.

Asynchronous methods return `PortFuture<'a, T>`. The alias boxes and pins a future with output `Result<T, Unavailable>`. The concrete future stays private to the adapter. The future must be **`Send`** and may borrow the adapter for `'a`. It has no `Sync` or `'static` requirement.

Defer mutations until the future is polled. Constructing a future and then dropping it unpolled must leave state unchanged. This guarantee stops at the first poll. A caller that stops waiting later cannot assume the operation rolled back.

`RandomSource::fill` is synchronous. It writes into a caller-provided byte slice and returns `Result<(), Unavailable>` directly.

## Driven Port Catalogue

The core groups authority by what the caller can do. A single adapter can implement multiple traits. In memory, [`MemoryPrincipalDirectory`](../../crates/persica-server/src/memory/principal_directory.rs) provides identity, credential, and factor capabilities. In PostgreSQL mode, [`PostgresStore`](../../crates/persica-server/src/postgres/) implements the durable storage ports. Each use case sees only the traits in its context.

### Clients and External Trust

- `ClientLookup` finds one registered client by ID. `ClientAdmin` owns creation, replacement, public key updates, status, deletion, and bounded listing.
- `ClientMetadataResolver` resolves a URL identifier under local policy. The [metadata adapter](../../crates/persica-server/src/client_metadata.rs) handles network access and caching. The disabled adapter makes no outbound request.
- `TrustedIssuers` looks up an external policy by ID or exact issuer URL. `TrustedIssuerAdmin` manages policies and enforces uniqueness of both identifiers.
- `ExternalKeyDirectory` supplies verification keys for a trusted issuer. The [key adapter](../../crates/persica-server/src/external_keys.rs) handles caching and limits refreshes for an unknown key ID.
- `QuotaLimiter` counts token issuance requests for an authenticated client. The [limiter](../../crates/persica-server/src/memory/quota_limiter.rs) is local to each process in both storage modes.

### Principals and Sign-In

- `PrincipalLookup` resolves a sign-in name or finds an identity by subject. `PrincipalAdmin` manages the identity and initial credential together. It preserves enrolled factors on replacement.
- `CredentialStore` retrieves a password verifier. `CredentialCheck` compares it with a submitted secret under the adapter's concurrency limit.
- `AttemptLimiter` counts an attempt and tests the limit atomically. The password flow counts by submitted name before resolving it, so registered and unknown names follow the same lockout rule.
- `TotpStore` manages TOTP factors, accepted steps, and recovery codes. `PasskeyStore` manages enrolled credentials and their signature counters.
- `Sessions` owns parked authorization requests and authenticated browser sessions. `ChallengeStore` owns the single-use challenges for TOTP enrollment and passkey ceremonies.

### Requests and Grants

- `ParStore` holds pushed authorization requests under handle digests. A different client cannot consume a live request by presenting its handle.
- `Grants` owns [grant transitions](domain-model.md#why-grant-is-one-aggregate), including single-use codes, refresh rotation, and revocation. The store receives code and token digests. The caller retains the raw values for delivery.
- `ReplayStore` records a digest at most once while it is live. It distinguishes client assertions, DPoP proofs, and external assertions. Client authentication can check replay without authority to create or revoke grants.

### Signing, Randomness, and Audit

- `Signer` signs exact bytes with a named key. `KeyDirectory` returns published public keys. [`FileKeys`](../../crates/persica-server/src/keys.rs) implements both. Discovery needs only the public directory. The [publication rules](domain-model.md#signing-key-publication) govern which keys it exposes.
- `RandomSource` supplies bytes. [`Entropy`](../../crates/carozo/src/entropy.rs) uses them to mint domain values such as a session ID or authorization code. The server chooses the source.
- `AuditSink` appends an ordered trail and answers bounded queries. The server chooses when to call it, as described in the [audit trail contract](#the-audit-trail-contract).

## Where a Port Does Not Belong

Pass immutable values such as `Issuer`, `Timestamp`, and `Policy` directly. Use [`carozo-crypto`](../../crates/carozo-crypto/README.md) for pure primitives. The costly password comparison warrants a port because its adapter must schedule and bound the work.

Keep listeners, command-line parsing, configuration files, certificate reloads, rendering, logs, metrics, and trace export in `persica-server`. The [`reconcile` command](../reference/cli.md#reconcile-registrations) calls the running administrative API. It needs no separate registration trait in the core.

## The Audit Trail Contract

A [decision](domain-model.md#domain-security-events) pairs an operation's answer with an ordered trail. Handle every returned trail before responding, including trails for denials and refusals. An empty trail is valid. For example, [`discover`](../../crates/carozo/src/discovery.rs) reads the published keys and returns an empty trail.

The sign-in handler passes the decision to [`diagnostics::persist_decision`](../../crates/persica-server/src/diagnostics.rs). It emits structured diagnostics, attempts to record any nonempty trail, and returns the outcome for rendering. `AuditSink::record` appends one trail atomically in order. The append commits separately from the operations that produced it.

If the append fails, the server logs the failure and the metered sink counts it. The original decision stands. An administrative audit query depends on the sink to answer, so a failed read returns `Fault::Unavailable`. See [observability](../reference/observability.md) for the operator's view.

## How the Boundary Is Enforced

Use the [development environment](../../CONTRIBUTING.md#development-environment) from the repository root. Start a new port with an in-memory implementation and a [shared conformance suite](../../crates/persica-testkit/src/conformance/). Run async tests on a real runtime.

```sh
cargo xtask gate-deps
cargo nextest run --locked \
  -p persica-server --test conformance
cargo xtask verify-postgres
```

- [`gate-deps`](../../crates/xtask/src/gate_deps.rs) checks the core dependency allowlist, entropy restrictions, pure source imports, and port declarations. Review the guarantees in the interface comments separately.
- The [server tests](../../crates/persica-server/tests/conformance.rs) run the shared suites against the adapters the server uses. Check expected refusals, isolation between identifiers, competing calls, and [unpolled futures](../../crates/persica-testkit/src/conformance/lazy.rs).
- [`verify-postgres`](../../crates/xtask/src/postgres.rs) starts a temporary database and runs the [PostgreSQL conformance tests](../../crates/persica-server/tests/postgres_conformance.rs) alongside persistence, recovery, and readiness checks. Ordinary workspace tests skip the live database cases.

For a concrete concurrency test, read the [session suite](../../crates/persica-testkit/src/conformance/sessions.rs). It races callers with different authentication strengths against one parked request and checks the resulting session and consent state.
