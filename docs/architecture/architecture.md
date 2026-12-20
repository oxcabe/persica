# System Architecture

Persica is a self-hosted, headless OAuth 2.1 and OpenID Connect identity provider written in pure Rust with a sans-IO protocol core (`carozo`). This document describes the implemented system structure, runtime flows, deployment topology, and deliberate scope boundaries, while delegating vocabulary, port contracts, threats, dependencies, and decision records to their canonical documents.

## System Purpose and Quality Goals

One `persica` process serves one trust domain and one root `https` issuer in pure Rust with zero C, zero assembly, and zero `unsafe` code in the default build. See [Specifications Reference](../reference/specifications.md) for the complete normative standard inventory across five core surfaces:

- **Post-quantum transport and signing:** Terminates TLS 1.3 over HTTP/2 with hybrid post-quantum key exchange across operator-managed `files`, embedded `internal` PKI, and pure-Rust `acme` modes. Publishes discovery metadata and a multi-key JWKS with zero-downtime rotation across classical (`ES256`, `Ed25519`, `ES384`) and post-quantum (`ML-DSA`) signing algorithms.
- **Interactive sign-in, MFA, and consent:** Runs OAuth 2.1, OpenID Connect, and MCP browser flows with mandatory PKCE `S256`, optional PAR, opt-in CIMD clients, structured authorization details, and step-up authentication. Supports WebAuthn resident passkeys, TOTP with single-use recovery codes, minimal anti-phishing HTML consent views, and RP-initiated logout.
- **Service authentication and workload federation:** Authenticates confidential and workload clients with HTTP Basic, asymmetric JWT assertions, dedicated mutual TLS (including SPIFFE trust-domain isolation), or secretless federated JWTs. Issues service, delegation-only token-exchange, external JWT-bearer, and two-leg ID-JAG grants with mutually exclusive DPoP or certificate sender binding.
- **Token lifecycle and non-human governance:** Rotates single-use refresh tokens with atomic replay revocation, serves revocation and introspection, and enforces sign-in lockouts and per-peer rate limits. Governs non-human clients with instant suspension, ephemeral client TTLs, per-key validity windows, and post-authentication token quotas.
- **Headless operations and persistence:** Isolates REST, opt-in unary gRPC, declarative reconciliation, audit queries, Prometheus metrics, and bounded OTLP trace export on an administrative listener. Persists state in memory or PostgreSQL across stateless replicas and ships with hardened Kubernetes manifests and a Nix-built Linux OCI image under `Apache-2.0`.

Three ranked quality goals govern every architectural decision. When two goals conflict, the higher-ranked goal wins.

| Priority | Quality goal | Observable meaning |
| --- | --- | --- |
| 1 | Misuse resistance | Protocol defects fail at compile time wherever possible and fail automated property or adversarial tests everywhere else. |
| 2 | Auditability | A reviewer can read the entire security-relevant protocol core in one sitting without tracing framework indirection. |
| 3 | Operational honesty | The server exposes its bound address, active key, store mode, readiness state, and startup refusals directly without requiring a debugger. |

Four stakeholder groups rely on this architecture.

| Stakeholder | Primary concern | Canonical documentation |
| --- | --- | --- |
| Operator | Safe configuration, key and secret permissions, PostgreSQL migrations, readiness probes, backup, and rollback. | [Documentation Hub](../README.md) and [Configuration Reference](../reference/configuration.md) |
| Integrator | Strict OAuth 2.1 endpoint contracts, PKCE enforcement, CORS rules, and token verification. | [HTTP Endpoints Reference](../reference/http-endpoints.md) and [Sample Browser Client](../../examples/browser-client/README.md) |
| Security reviewer | Core purity, compile-time guards, constant-time checks, linear parsers, threat controls, and bounded supply chain. | This document, [Threat Model](threat-model.md), [Domain Model](domain-model.md), and [Dependencies Reference](../reference/dependencies.md) |
| Contributor | Clean vertical slices, port contracts, deterministic local verification gates, and decision records. | [Ports and Adapters](ports-and-adapters.md), [Contributing Guide](../../CONTRIBUTING.md), and [Architecture Decision Records](../adr/README.md) |

## Architectural Constraints

Hard technical and organizational constraints set a floor that the design must clear and never trade away against features.

| Constraint | Concrete rule | Enforcement mechanism |
| --- | --- | --- |
| Pure Rust default build | Zero C or assembly crates in the default build (`cargo tree -p persica-server --edges normal,build --target all`). | Internal `persica-tls` provider ([ADR 0004](../adr/0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md)), RustCrypto and dalek crates, `sqlx` with `tls-none`, `cargo xtask gate-deps` Check 5, and `deny.toml` review. |
| Memory safety | Unsafe code is forbidden across every workspace crate and binary. | Workspace lint `unsafe_code = "forbid"` in `Cargo.toml` and `#![forbid(unsafe_code)]` at crate roots. |
| Rust edition and MSRV | Edition 2024 with MSRV `1.94` (set by `sqlx 0.9.1`) and development toolchain `1.94.1`. | `Cargo.toml`, `rust-toolchain.toml`, and `flake.nix` via `rust-overlay`. |
| Core purity boundary | `carozo` and `carozo-crypto` perform no input or output (IO) and access no clock, environment, socket, or entropy source. | `clippy.toml` (`clippy::disallowed_methods`) and fail-closed `cargo xtask gate-deps` ([ADR 0001](../adr/0001-enforce-pure-protocol-core-and-dependency-budget.md)). |
| Transport protocol floor | Inbound listeners enforce TLS 1.3 with ALPN `h2` only and carry zero inbound HTTP/1.1 parser; `outbound_http` defaults to `h2`-only with opt-in single-use TLS 1.3 HTTP/1.1 fallback ([ADR 0004](../adr/0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md)). | `rustls` with `tls12` disabled, `cargo xtask gate-deps` Check 6 (forbidding inbound HTTP/1.1 or auto builders and confining `client::conn::http1` to `outbound_http.rs`), and interop probes. |
| Linear parsing | Zero regular expressions and zero `regex` dependencies anywhere in the workspace. | Hand-written bounded linear byte, CBOR, COSE ([ADR 0008](../adr/0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md)), and Proto3 (`proto_wire`, [ADR 0013](../adr/0013-provide-headless-admin-surface-bounded-proto3-grpc-and-reconciler.md)) decoders, [core-deps.allow](../../crates/xtask/core-deps.allow), and `cargo xtask gate-deps` Check 5. |
| Normative specification traceability | Protocol rules trace directly to the published IETF, OpenID Foundation, FIDO, NIST, and MCP specifications and errata. | Indexed in [Specifications Reference](../reference/specifications.md) and verified by RFC known-answer and conformance test suites. |

## System Context and Scope

One running `persica` process serves one trust domain and one root `https` issuer. All external interactions cross explicit protocol, administrative, or storage adapters in `persica-server`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/listeners-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="../assets/listeners-light.svg">
  <img src="../assets/listeners-light.svg" alt="Listener isolation diagram showing browsers, mTLS workloads, and operators connecting over TLS 1.3 HTTP/2 to isolated Public, mtls, and admin listeners inside persica-server over the sans-IO carozo core">
</picture>

### Technical Interfaces

The `persica` binary exposes six external interfaces:

- **Public HTTPS/2 protocol surface:** Serves discovery, JWKS, interactive authorization, PAR, token issuance, revocation, introspection, UserInfo, logout, MFA ceremonies, static UI assets (`/assets/persica.css`, optional `/assets/override.css`, and `[webauthn]`-gated `/assets/webauthn.js`), and health probes. Enforces per-peer rate limits, zero inline scripts, `Referrer-Policy: no-referrer`, and `acme-tls/1` interception ([ADR 0015](../adr/0015-serve-static-ui-assets-conditional-passkeys-and-anti-phishing-consent.md)). See [HTTP Endpoints Reference](../reference/http-endpoints.md).
- **Dedicated mutual TLS surface (optional `[mtls]`):** Terminates RFC 8705 client certificates on a separate TLS 1.3 HTTP/2 listener without sending `CertificateRequest` prompts to browsers ([ADR 0010](../adr/0010-terminate-mtls-on-dedicated-listener-with-exclusive-binding-and-live-reload.md)). Isolates per-trust-domain SPIFFE bundles from general PKI CAs, supports live trust reloads, and advertises `mtls_endpoint_aliases`. See [Configuration Reference](../reference/configuration.md).
- **Isolated administrative surface (optional `[admin]`):** Serves headless `/admin/v1/*` management, audit queries, Prometheus `/metrics`, and opt-in unary gRPC (`persica.admin.v1.AdminService`, zero reflection) over a separate zero-CORS listener ([ADR 0013](../adr/0013-provide-headless-admin-surface-bounded-proto3-grpc-and-reconciler.md)). Authenticates callers in constant time against live-reloading `AdminTokenRing`. See [HTTP Endpoints Reference](../reference/http-endpoints.md).
- **Durable storage interface (optional `[store]`):** Connects to PostgreSQL via `sqlx` (`tls-none`), refusing non-loopback cleartext TCP URIs unless explicitly overridden ([ADR 0003](../adr/0003-persist-state-in-postgresql-with-explicit-migrations-and-loopback-guard.md)). Persists runtime flows, grants, clients, trusted issuers, principals, MFA factors, signing-key metadata, encrypted ACME state, and append-only audit records. See [Persistence and Schema Model](#persistence-and-schema-model).
- **Operator CLI and filesystem interface:** Provides offline provisioning (`init`, `keygen`, `hash-password`), schema migration (`migrate`), and client-only declarative reconciliation (`reconcile`) over `/admin/v1/*` ([ADR 0013](../adr/0013-provide-headless-admin-surface-bounded-proto3-grpc-and-reconciler.md)). Reads one strict TOML configuration file, PKCS#8 signing keys, TLS material, trust bundles, and mode-`0600` secrets. See [Configuration Reference](../reference/configuration.md).
- **Outbound federation and observability interfaces:** Fetches external JWKS and opt-in CIMD documents through SSRF-pinned `outbound_http` ([ADR 0004](../adr/0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md), [ADR 0011](../adr/0011-federate-cloud-workloads-with-ssrf-pinned-jwks-and-post-auth-quotas.md), [ADR 0012](../adr/0012-isolate-cimd-id-jag-rar-and-atomic-step-up-for-agentic-clients.md)). Emits structured JSON logs, Prometheus `/metrics` with closed-enum labels, and optional bounded OTLP traces with W3C `traceparent` propagation ([ADR 0014](../adr/0014-export-bounded-zero-sdk-telemetry-and-run-offline-verification-gates.md)).

## Deliberate Scope Boundaries

Persica stays small and auditable by excluding capabilities that expand the attack surface, weaken single-tenant isolation, or introduce legacy protocol complexity.

- **Headless administration only (no admin web dashboard):** Administrative control runs exclusively over the isolated `[admin]` REST and opt-in unary gRPC surface, declarative `persica reconcile`, and offline CLI commands ([ADR 0013](../adr/0013-provide-headless-admin-surface-bounded-proto3-grpc-and-reconciler.md)). The only browser-facing HTML views are the minimal end-user sign-in, MFA, consent, and logout pages.
- **No first-party RSA signing:** First-party token signing supports `ES256`, `Ed25519`, `ES384`, and FIPS 204 `ML-DSA` (`ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`). RSA (`RS256` and `PS256`) is strictly verify-only for external federated issuers and WebPKI certificate chains ([ADR 0006](../adr/0006-sign-tokens-with-ecdsa-ed25519-and-ml-dsa-using-atomic-key-rotation.md), [ADR 0007](../adr/0007-enforce-witness-typed-jwt-verification-refresh-rotation-and-isolated-external-rsa.md)).
- **Deferred enterprise and legacy protocols:** SAML 2.0 federation, LDAP and Active Directory connectors, SCIM directory provisioning, JWT-Secured Authorization Requests (JAR, RFC 9101), OpenID Connect Back-Channel Logout, OAuth Transaction Tokens (`draft-ietf-oauth-transaction-tokens`), OpenID Connect CIBA, and WIMSE WIT/WPT credentials are intentionally excluded from this server ([ADR 0012](../adr/0012-isolate-cimd-id-jag-rar-and-atomic-step-up-for-agentic-clients.md)).
- **Single-tenant process model and non-embedded storage:** Multi-tenancy inside one process, runtime scripting engines, and embedded SQLite or Raft clusters are omitted by design. Operating system process isolation and dedicated PostgreSQL databases separate trust domains ([ADR 0003](../adr/0003-persist-state-in-postgresql-with-explicit-migrations-and-loopback-guard.md)).

## Architectural Solution Strategy

The following load-bearing strategies achieve the ranked quality goals while keeping complexity minimal:

1. **Pure protocol core and impure IO shell:** `carozo` and `carozo-crypto` perform zero IO. Every driving port receives parsed data, an immutable `Policy`, a `Timestamp`, and explicit driven ports, enabling deterministic unit, property, and adversarial tests without databases or sockets ([ADR 0001](../adr/0001-enforce-pure-protocol-core-and-dependency-budget.md)).
2. **Two closed result channels (`Outcome<T>` and `Fault`) inside `Decision<T>`:** Protocol denials are expected domain outcomes (`Outcome::Denied(ProtocolError)`) and never travel through the infrastructure error channel (`Fault`). `Fault` carries no serialization and can never render to an HTTP client. Every `#[must_use]` `Decision<T>` bundles the outcome with its ordered `AuditTrail` so adapters cannot drop security events.
3. **One `Copy` capability context per driving port:** Each protocol and administrative driving port receives a narrow `Copy` context struct (such as `AuthorizeCaps`, `TokenCaps`, or `AdminClientsCaps`) holding only shared references and `Copy` values. No use case can reach a capability outside its context, and `&self` port methods prevent unnecessary serialization across concurrent handlers ([ADR 0002](../adr/0002-split-driven-ports-for-least-authority-and-atomic-transitions.md)).
4. **One atomic port method per aggregate transition:** Driven ports accept owned domain values, return erased `PortFuture<'_, T>` (`Send + Sync`, avoiding `async-trait`), never accept a transaction handle, and guarantee aggregate atomicity inside one method call.
5. **One process and one store per trust domain:** The server holds no tenant column and no realm parameter. Operating system process boundaries and database credentials enforce isolation rather than per-query predicates.
6. **Strict dependency budget and fail-closed gates:** Every crate enters [Dependencies Reference](../reference/dependencies.md) before entering a manifest. The `cargo xtask gate-deps` gate enforces cross-target equality against [core-deps.allow](../../crates/xtask/core-deps.allow), zero C, assembly, and `regex` crates across `persica-server`, inbound HTTP/2-only isolation, and workspace publishability, while `cargo xtask docs` verifies links, ADRs, and prose offline ([ADR 0014](../adr/0014-export-bounded-zero-sdk-telemetry-and-run-offline-verification-gates.md)).

## Building Block Structure

The workspace contains six crates. A crate boundary exists only where the compiler must enforce a dependency direction or separate test and automation tooling from shipped binaries.

```mermaid
flowchart TB
    Server["persica-server (Impure: HTTP/2, CLI, Reconciler, Telemetry, Adapters)"]
    Tls["persica-tls (Pure-Rust TLS 1.3 CryptoProvider and Hybrid ML-KEM)"]
    Testkit["persica-testkit (Test Support: Conformance, Corpus, Fuzzers, Load)"]
    Xtask["xtask (Pure-Rust Automation, Gates, and Evidence Runner)"]

    subgraph PureBoundary["Pure Boundary (Zero IO and Zero Entropy)"]
        Core["carozo (Domain, JOSE, Federation, mTLS Types, Ports)"]
        Crypto["carozo-crypto (ES256, ES384, Ed25519, ML-DSA, Verify-Only RSA, Argon2id)"]
    end

    Server -->|"driving and driven ports"| Core
    Server -->|"signing and hashing"| Crypto
    Server -->|"TLS 1.3 provider"| Tls
    Core -->|"verification and digests"| Crypto
    Server -.->|"dev-dependency"| Testkit
    Testkit -->|"port conformance"| Core
    Testkit -->|"crypto vectors"| Crypto
    Testkit -->|"TLS 1.3 client provider"| Tls
    Xtask -.->|"invokes workspace gates"| Server
```

### Workspace Crates

The following table maps each workspace crate to its core responsibility and dependency boundary. See [Ports and Adapters](ports-and-adapters.md) and [Dependencies Reference](../reference/dependencies.md) for port catalogues and approved crates.

| Crate | Responsibility | Purity and dependency boundary |
| --- | --- | --- |
| `carozo` | Pure OAuth 2.1, OpenID Connect, MCP, and federation state machines, domain types, linear decoders, JOSE codec, capability contexts, and driven port traits. | Pure, publishable; zero IO or entropy; exact dependencies pinned in [core-deps.allow](../../crates/xtask/core-deps.allow). |
| `carozo-crypto` | Pure-Rust signing, verification, digest, TOTP, HMAC, and Argon2id primitives (`ES256`, `ES384`, `Ed25519`, `ML-DSA`, verify-only external `RS256` and `PS256`). | Pure, publishable; zero IO and zero entropy sources across all features. |
| `persica-tls` | Focused TLS 1.3 `rustls::crypto::CryptoProvider` with RFC 10024 hybrid ML-KEM key exchange, classical ECDHE fallback, and verify-only RSA WebPKI chains ([ADR 0004](../adr/0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md)). | Unpublished internal crate; uses OS `getrandom`; zero C, assembly, `unsafe`, TLS 1.2, or QUIC. |
| `persica-server` | Ships the `persica` CLI, reconciler, strict TOML loader, public, `[mtls]`, and `[admin]` HTTP/2 and gRPC listeners, outbound SSRF client, minimal HTML views, telemetry, memory adapters, and PostgreSQL store. | Impure composition root; zero C, assembly, or `regex`; inbound listeners enforce HTTP/2 only. |
| `persica-testkit` | Shared async port conformance suites, deterministic test doubles, X.509 and SPIFFE minters, adversarial corpus, parser and TLS fuzzers, load harness, and OIDC conformance runner. | Unpublished test support crate (`publish = false`); never linked into release binaries. |
| `xtask` | Pure-Rust workspace automation, quality and dependency gates, packaging, release checks, and runtime evidence suites (`cargo xtask`) ([ADR 0014](../adr/0014-export-bounded-zero-sdk-telemetry-and-run-offline-verification-gates.md)). | Unpublished automation crate (`publish = false`); zero shell or Python scripts. |

### Port Contracts and Composition

Port traits live exclusively in `carozo`, and production adapters live exclusively in `persica-server`. [Ports and Adapters](ports-and-adapters.md) is the single source of truth for the port existence tests, interface rules, driving capability contexts, and driven port catalogue.

Inside `persica-server`, `composition.rs` wires either the in-memory runtime adapters or `PostgresStore` once at startup. Every public HTTP handler builds its narrow capability context from shared `Arc` handles, reads the system clock once per request, executes one core driving port, emits and persists every event in `Decision.audit`, and maps `Outcome` or `Fault` onto an HTTP response. On the isolated `[admin]` surface, `AdminControl` provides one transport-neutral boundary bridging HTTP/JSON (`admin_service/`) and opt-in unary gRPC (`admin_grpc/`) to `carozo` administrative ports and canonical Proto3 contracts in `proto/`.

## Runtime Interaction Scenarios

The following scenarios describe live runtime interactions across building blocks.

### Authorization Code Flow with PKCE, PAR, and DPoP

```mermaid
sequenceDiagram
    participant Browser as Principal Browser
    participant Client as OAuth Client
    participant Server as persica
    participant Store as Store Adapter

    opt Optional Pushed Authorization Request
        Client->>Server: POST /oauth2/par (client auth, optional DPoP)
        Server->>Store: ParStore.store_par (ParHandleHash)
        Server-->>Client: 201 Created (request_uri, expires_in)
    end

    Browser->>Server: GET /oauth2/authorize (PKCE S256 or request_uri)
    Server->>Store: ParStore.consume_par and Sessions.park
    Server-->>Browser: 200 HTML Sign-In Form + __Host-persica-correlator

    Browser->>Server: POST /oauth2/authorize (password, optional TOTP)
    Server->>Store: AttemptLimiter.attempt, CredentialCheck, Sessions.admit
    Server-->>Browser: 200 HTML Consent Prompt + __Host-persica-session, rotated correlator

    Browser->>Server: POST /oauth2/authorize (decision=approve)
    Server->>Store: Sessions.consume and Grants.create (CodeHash, AuthStrength)
    Server-->>Browser: 303 See Other (code, state, iss)

    Client->>Server: POST /oauth2/token (code, code_verifier, optional DPoP)
    Server->>Store: ReplayStore.consume_replay_jti, Grants.redeem, Grants.issue
    Server-->>Client: 200 OK (access_token, id_token, refresh_token)
```

1. **Discovery (`GET /.well-known/oauth-authorization-server` or `openid-configuration`):** Returns the atomically cached discovery JSON document advertising supported endpoints, PKCE `S256`, PAR, DPoP algorithms, client authentication methods, and assurance claims. `/oauth2/jwks` returns the atomically cached multi-key public key set; both snapshots swap together on `SIGHUP` or administrative key rotation.
2. **Optional Pushed Authorization Request (`POST /oauth2/par`):** Authenticated confidential clients or public clients push authorization parameters over TLS 1.3 with optional `DPoP` proof or `dpop_jkt`. `par::push` validates parameters, parks a single-use `PushedAuthorization` via `ParStore::store_par`, and returns `201 Created` with a 256-bit `request_uri` handle and `expires_in` (`60` seconds default).
3. **Authorization start (`GET /oauth2/authorize`):** The adapter parses the query and optional `__Host-persica-session` cookie, then invokes `authorize::begin`. When `request_uri` is present, the core consumes the pushed authorization atomically via `ParStore::consume_par`, rejects extra query parameters, and re-validates client policy. For direct requests, the core validates client, exact redirect URI, PKCE `S256`, scope, and optional `dpop_jkt` before parking a `ParkedRequest` via `Sessions::park` and setting `__Host-persica-correlator`.
4. **Sign-in submission (`POST /oauth2/authorize` or `/oauth2/webauthn/authenticate/*`):** For password and TOTP sign-in, the adapter enforces form media type, body caps, and constant-time double-submit match against `__Host-persica-correlator`. `signin::submit` calls `AttemptLimiter::attempt` before `PrincipalLookup::resolve`, checks any enrolled TOTP or recovery code before acquiring an Argon2id permit, and calls `Sessions::admit` after password match ([ADR 0008](../adr/0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md)). Passkey sign-in runs via static `/assets/webauthn.js` (`script-src 'self'; connect-src 'self'`) through Conditional UI on `Page::SignIn` or standalone `/oauth2/webauthn/authenticate`, verifies the assertion and monotonic `sign_count`, calls `Sessions::admit`, and navigates to canonical cookie-bound `GET /oauth2/authorize/consent` ([ADR 0015](../adr/0015-serve-static-ui-assets-conditional-passkeys-and-anti-phishing-consent.md)).
5. **Consent decision (`POST /oauth2/authorize` with `decision`):** After verifying the double-submitted correlator handle, `authorize::decide` consumes the parked request via `Sessions::consume`. On `approve`, the core creates the `Grant` and `CodeHash` atomically via `Grants::create` and redirects (`303 See Other`) with `code`, `state`, and `iss`. On `deny`, the core redirects (`303`) with `error=access_denied`, `state`, and `iss`.
6. **Token exchange, sender binding, revocation, and introspection (`POST /oauth2/token`, `/oauth2/revoke`, `/oauth2/introspect`, `/oauth2/userinfo`):** Clients authenticate with HTTP Basic, `private_key_jwt` (RFC 10070 issuer-only `aud` and `replay_jti`), `[mtls]`, or `federated_jwt` ([ADR 0009](../adr/0009-enforce-pkce-par-private-key-jwt-and-dpop-sender-binding.md)). When DPoP is supplied or required, `VerifiedDpopProof` enforces RFC 9449 checks, stateless HMAC-SHA256 `DPoP-Nonce` rotation, and `cnf.jkt` binding before code redemption or refresh rotation. `/oauth2/userinfo` refuses service tokens and Bearer downgrade on bound tokens, `/oauth2/revoke` invalidates grants without cross-client disclosure, and `/oauth2/introspect` returns RFC 7662 metadata to authorized confidential callers.

### Concurrent Redemption, Rotation, and Replay Protection

When concurrent token requests present the same authorization code or refresh token simultaneously, `Grants::redeem` and `Grants::rotate` execute a single atomic transition:

- In `MemoryGrants`, one lock acquisition transitions the code or refresh generation and revokes the grant on replay.
- In `PostgresStore`, one transaction locks the `"grant"` and `grant_code` or `grant_token` rows with `SELECT ... FOR UPDATE`, marks the code consumed or rotates the refresh token generation, and commits.

Exactly one caller succeeds and receives tokens. Every losing caller on code replay receives `Redemption::Consumed(GrantId)`, revokes the grant via `Grants::revoke`, emits `AuditEvent::CodeReplayed`, and returns `400` with `{"error":"invalid_grant"}`. Every losing caller on refresh replay receives `Rotation::Replayed(GrantId)` after atomic grant revocation inside `Grants::rotate`, emits `AuditEvent::RefreshTokenReplayed`, and returns `400` with `{"error":"invalid_grant"}`.

### Startup Fail-Closed Checks, Readiness, Pruning, and Shutdown

At startup, `persica serve` parses configuration strictly, checks mode-`0600` permissions on all secret files, and verifies TLS certificate-to-key pairing. It runs one startup signing self-check, caches the verdict, and renders discovery and JWKS bytes once. When `[store]` is present, startup connects to PostgreSQL, verifies that all embedded migrations are applied without running DDL, serializes initial signing-key metadata synchronization on the single-row `instance` lock across concurrent replicas, and confirms that `instance.issuer` equals `server.issuer`. Startup also spawns a supervised 60-second background pruning task for expired ephemeral rows while retaining authorization-code `"grant"`, `grant_code`, and refresh-token replay history.

During service, `/healthz` reports process liveness only, while `/readyz` combines the cached signing verdict with a live bounded `SELECT 1` probe (2-second timeout, coalesced behind a 500 ms singleflight cache) against PostgreSQL. On `SIGINT` or `SIGTERM`, the process stops accepting connections, drains in-flight requests for up to 5 seconds, cancels and awaits the pruning task, closes the PostgreSQL pool, and exits with status 0.

## Deployment Topology and Infrastructure

Each deployment runs one `persica` binary per trust domain and issuer.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/deployment-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="../assets/deployment-light.svg">
  <img src="../assets/deployment-light.svg" alt="Deployment topology diagram showing stateless persica replicas serving TLS 1.3 HTTP/2 traffic backed by PostgreSQL 18, mode-0600 key and trust bundle files, optional SSRF-pinned outbound TLS, and optional OTLP trace export">
</picture>

| Deployment mode | Runtime adapters | Operational topology |
| --- | --- | --- |
| In-memory (`[store]` omitted) | `MemorySessions`, `MemoryChallengeStore`, `MemoryParStore`, `MemoryAttemptLimiter`, `MemoryGrants`, `MemoryReplayStore` | Local development, isolated testing, and stateless metadata inspection. State clears on restart. |
| PostgreSQL (`[store]` configured) | `PostgresStore` (`sqlx` `tls-none`, pool cap 1 to 256) | Durable single-trust-domain deployment supporting one or more stateless `persica` replicas sharing one PostgreSQL database and one `dpop.nonce_secret` file. Parked requests, PAR handles, sessions, attempt windows, replay `jti` entries, and grants survive restarts. |

Four infrastructure boundaries shape production deployments:

- **Inbound TLS 1.3 and HTTP/2:** The listener terminates TLS 1.3 with ALPN `h2` directly via `rustls` and pure-Rust `persica-tls` ([ADR 0004](../adr/0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md)), preferring RFC 10024 hybrid post-quantum key exchange ahead of classical groups. Operators select one closed mode: `files` (live reload via `SIGHUP`, `/admin/v1/tls/reload`, or file-mtime polling), `internal` (embedded pure-Rust local PKI), or `acme` (pure-Rust `TLS-ALPN-01` and ARI with local disk or encrypted PostgreSQL HA coordination per [ADR 0005](../adr/0005-support-closed-tls-modes-live-reload-and-pure-rust-acme.md)).
- **Packaging, Compose, and Kubernetes manifests:** The repository ships a shell-free distroless `Containerfile` (UID `65532`), a reproducible Linux Nix OCI image (`nix build .#persica-oci`), a Compose stack (`deploy/compose/compose.yaml`), and a hardened Kustomize base (`deploy/kubernetes/base/`) enforcing Restricted Pod Security Standards, mode-`0400` Secrets, `cert-manager` P-384 certificates, Kubernetes 1.29 native `pg-tls-sidecar` mTLS, `persica migrate` and `persica reconcile` Jobs, `NetworkPolicy`, `PodDisruptionBudget`, and Prometheus `ServiceMonitor`.
- **Database transport (`tls-none`) and loopback guard:** To keep the default build free of C, `sqlx` disables native TLS. Both `persica serve` and `persica migrate` refuse non-loopback cleartext TCP PostgreSQL URIs unless `store.allow_insecure_tcp = true` is configured explicitly ([ADR 0003](../adr/0003-persist-state-in-postgresql-with-explicit-migrations-and-loopback-guard.md)), keeping production connections on Unix sockets, loopback, a pod-local mTLS sidecar (`pg-tls-sidecar`), or an encrypted service mesh.
- **Database provisioning:** Operators run `persica migrate --config <path>` before starting `persica serve`. The `migrate` subcommand verifies `instance.issuer` on existing databases before running embedded DDL and records the issuer on empty databases.

See [Deploy on Kubernetes](../how-to/deploy-on-kubernetes.md), [Deploy with PostgreSQL](../how-to/deploy-with-postgresql.md), and [Manage Keys and TLS](../how-to/manage-keys-and-tls.md) for concrete operational procedures.

## Crosscutting Architectural Concepts

This section summarizes the system-wide invariants that cut across every module.

### Domain Model, Port Boundaries, and Threat Model

[Domain Model](domain-model.md) owns the two bounded contexts (`Authorization` and `Identity`), ubiquitous language, aggregate lifecycles, and the complete `AuditEvent` catalog. [Ports and Adapters](ports-and-adapters.md) owns the port contract rules and catalogue. [Threat Model](threat-model.md) owns the trust boundaries, protected assets, adversary model, control matrix, and residual risk analysis.

### Type-Level and Runtime Misuse Protections

Every guard in the table below is active in the current build.

| Mechanism | Guard | Vulnerability class removed |
| --- | --- | --- |
| Compile-time | Distinct newtypes (`ClientId`, `ClientMetadataUrl`, `ClientIdentifier`, `AccessToken`, `AuthorizationCode`, `GrantId`, `SessionId`, `ParkedHandle`, `ParRequestUri`, `JwkThumbprint`, `CertThumbprint`, `SpiffeId`, `TrustedIssuerId`, `DpopNonce`, `ChallengeId`) with no `From`, `Deref`, or `AsRef` between incompatible kinds | Registered versus CIMD client confusion and token, handle, thumbprint, issuer, SPIFFE ID, nonce, and challenge substitution |
| Compile-time | `Secret`, `TotpSecret`, `TotpCode`, `RecoveryCode`, and `DpopNonceKey` with redacted `Debug`, no `Display` or `Serialize`, and `zeroize` on drop | Credential, second-factor, and HMAC key leakage into logs and traces |
| Compile-time | Closed enums and sealed types (`Algorithm`, `ExternalAlgorithm`, `ConfirmationClaim`, `TokenBindingPolicy`, `CertTrust`, `AuthContext`, `GrantedPermissions`, `ClientStatus`, `ExternalReplayPolicy`, `Acr`, `Amr`, `AllowedGrants`, `AuthMethod`) | First-party RSA issuance, dual sender-binding ambiguity, SPIFFE-to-general-PKI trust confusion, empty grants, algorithm confusion, and malformed assurance claims |
| Compile-time | `Audience` parsed and normalized value type | Token replay across resource servers |
| Compile-time | `Timestamp` (milliseconds) and `Lifetime` newtypes with one `NumericDate` conversion | Expiry arithmetic unit confusion |
| Compile-time | `Scope` parsed set with full RFC 6749 alphabet ([ADR 0008](../adr/0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md)) and canonical serialization | Scope escalation through duplicate or mixed-case values |
| Compile-time | Dedicated `Copy` capability context per driving port ([ADR 0002](../adr/0002-split-driven-ports-for-least-authority-and-atomic-transitions.md)) | Privilege escalation across capabilities |
| Compile-time | Closed `Outcome<T>` channel separated from unserializable `Fault` | Information disclosure through error rendering |
| Compile-time | Closed witness structs (`VerifiedAccessToken`, `VerifiedIdToken`, `VerifiedIdTokenHint`, `VerifiedClientAssertion`, `VerifiedDpopProof`, `VerifiedExternalAssertion`, `VerifiedIdJagAssertion`) with private fields produced only by full verification pipelines ([ADR 0007](../adr/0007-enforce-witness-typed-jwt-verification-refresh-rotation-and-isolated-external-rsa.md), [ADR 0009](../adr/0009-enforce-pkce-par-private-key-jwt-and-dpop-sender-binding.md), [ADR 0011](../adr/0011-federate-cloud-workloads-with-ssrf-pinned-jwks-and-post-auth-quotas.md), [ADR 0012](../adr/0012-isolate-cimd-id-jag-rar-and-atomic-step-up-for-agentic-clients.md)) | Acting on tokens, assertions, or DPoP proofs whose signature, `typ`, `aud`, `client_id`, `resource`, `htu`, `htm`, `ath`, nonce, or replay check was skipped |
| Choke point | `RegisteredRedirects::matches` with exact string comparison (loopback port ignored for native clients only) | Open redirect and prefix-matching bypass |
| Choke point | `Entropy` as the sole minting wrapper around `RandomSource` | Fabricated identifiers, codes, challenges, nonces, or TOTP secrets inside the core |
| Choke point | `Policy` accessors resolving per-client overrides and `[passwords]` dummy Argon2id cost in one place | Inconsistent override resolution and unknown-account timing skew |
| Choke point | Constant-time SHA-256 PKCE verification in `token::exchange` | Authorization code interception and downgrade |
| Choke point | Unconditional HTML escaping at `Page::render`, static `/assets/persica.css` (`style-src 'self'`) and `[webauthn]`-gated `/assets/webauthn.js` (`script-src 'self'; connect-src 'self'` on WebAuthn pages only), zero inline `<script>` or `<style>` tags, universal `Referrer-Policy: no-referrer`, canonical cookie-bound `GET /oauth2/authorize/consent`, and `__Host-` double-submit cookies ([ADR 0008](../adr/0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md), [ADR 0015](../adr/0015-serve-static-ui-assets-conditional-passkeys-and-anti-phishing-consent.md)) | Cross-site scripting, clickjacking, phishing, and login, consent, or enrollment CSRF |
| Choke point | Bounded linear CBOR and `COSE_Key` decoders in `carozo` paired with strict ASN.1 DER verification in `carozo-crypto` ([ADR 0008](../adr/0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md)) | CBOR parser confusion, duplicate map keys, off-curve keys, and signature malleability |
| Choke point | TOTP verification before Argon2id permit acquisition and strict 512-byte password cap ([ADR 0008](../adr/0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md)) | Credential-stuffing Argon2id pool exhaustion and wrong-password TOTP consumption |
| Store semantics | Atomic single-use code redemption with replay revocation (`FOR UPDATE OF g, gc` in PostgreSQL) | Authorization code replay |
| Store semantics | Atomic attempt counting evaluated before `PrincipalLookup` across password, TOTP, and passkey failures | Brute-force races and account enumeration |
| Store semantics | Refresh token rotation with compare-and-swap family revocation on reuse ([ADR 0007](../adr/0007-enforce-witness-typed-jwt-verification-refresh-rotation-and-isolated-external-rsa.md)) | Stolen refresh-token persistence |
| Store semantics | Atomic monotonic TOTP `last_used_step` CAS, single-use recovery code deletion, and monotonic passkey `sign_count` clone detection | TOTP code replay, recovery code reuse, and cloned hardware authenticators |
| Store semantics | Single-statement atomic PAR consumption (`DELETE ... RETURNING` in `ParStore`) and atomic `replay_jti` upsert in `ReplayStore` ([ADR 0002](../adr/0002-split-driven-ports-for-least-authority-and-atomic-transitions.md)) | PAR request replay, `private_key_jwt` assertion replay, and DPoP proof replay across concurrent replicas |

### Compact JOSE Signing and Verification Rules

The compact JOSE serializer and verifier live inside `carozo::jwt`. Signing builds the signing input once (`<b64url(header)>.<b64url(payload)>`) and passes those exact bytes to `Signer::sign`, preventing re-serialization bugs. ECDSA (`ES256`, `ES384`) and `Ed25519` use deterministic signing, while `ML-DSA` accepts caller-supplied hedged randomness from `FileKeys` so `carozo-crypto` keeps zero entropy dependencies ([ADR 0006](../adr/0006-sign-tokens-with-ecdsa-ed25519-and-ml-dsa-using-atomic-key-rotation.md)).

Access tokens carry `typ: "at+jwt"`, `alg`, `kid`, `iss`, `sub`, `aud` (narrowed by RFC 8707 `resource` indicators), `client_id`, `iat`, `exp`, a freshly minted 128-bit `jti`, and optional `scope`, `authorization_details`, `cnf` (`jkt` or `x5t#S256`), and nested RFC 8693 `act` chains. Interactive `authorization_code` access tokens also emit `auth_time`, `acr`, and `amr`. Leg 1 ID-JAG assertions carry `typ: "oauth-id-jag+jwt"`, single-string `aud`, `resource`, `client_id`, `jti`, `iat`, and `exp`, returned with `token_type: "N_A"` ([ADR 0012](../adr/0012-isolate-cimd-id-jag-rar-and-atomic-step-up-for-agentic-clients.md)).

OpenID Connect ID tokens carry `typ: "JWT"`, `iss`, `sub`, `aud`, `iat`, `exp`, `auth_time`, closed `acr` and `amr`, initial `nonce`, and `at_hash` (`SHA-256` left 16 bytes for `ES256`, `SHA-384` left 24 bytes for `ES384`, `SHA-512` left 32 bytes for `Ed25519`, and `SHAKE256` left 32 bytes for `ML-DSA`).

Verification produces closed witness structs and enforces canonical base64url segments, duplicate-key-free JSON parsing, per-JWK `nbf` and `exp` bounds, embedded-key refusal (except validated public `jwk` on `dpop+jwt`), and a cross-protocol `typ` denylist on generic external assertions. First-party tokens verify against `KeyDirectory`, client assertions verify against registered or inline CIMD keys, and external assertions verify against verify-only `ExternalKeySet` (including verify-only `RS256` and `PS256`). ID-JAG assertions verify strictly through `VerifiedIdJagAssertion`, active access tokens confirm via `Grants::resolve`, and local RFC 8693 exchanges bind subject and actor tokens to the authenticated caller and confirmation claim.

### Persistence and Schema Model

PostgreSQL persistence is owned exclusively by `crates/persica-server/src/postgres/` and embedded runtime migrations (`Migrator::with_migrations` with `include_str!`, avoiding `sqlx` procedural macros), reaching `schema_version = 12` with migration `0012_hardening_indexes_and_scopes.sql`. Embedded SQL migrations define the following tables:

- `instance`: Single-row table (`CHECK (id = 1)`) pinning `issuer` to enforce one store per trust domain.
- `parked_request`, `par_request`, and `session`: Backing tables for `Sessions` and `ParStore`, storing SHA-256 `SessionHash` and `ParHandleHash` digests alongside OIDC `nonce`, `auth_time`, `acr`, `amr`, optional `required_acr`, optional `authorization_details_json`, optional `dpop_jkt`, and optional `requested_audience`.
- `auth_challenge`: Backing table for short-lived single-use TOTP enrollment and WebAuthn ceremony challenges (`ChallengeStore`).
- `attempt_window`: Backing table for `AttemptLimiter` with atomic upsert window evaluation and `locked_until` cooldown deadlines.
- `"grant"`, `grant_code`, `grant_token`, and `replay_jti`: Backing tables for `Grants` and `ReplayStore`, storing authorization codes, grant and subject kinds, assurance claims, optional `authorization_details_json`, exclusive `dpop_jkt` or `cert_thumbprint`, `audience`, `actor_chain_json`, and replay digests. Active refresh tokens use a partial unique index, active client grants index via `idx_grant_active_client`, and issued access `jti` digests update inside `FOR UPDATE` transactions.
- `signing_key`: Public metadata table (`kid`, `algorithm`, `public_jwk`, `status`, lifecycle timestamps, and zero private key bytes) preserving retention floors across restarts.
- `client`: Durable client registrations (`ClientLookup` and `ClientAdmin`) covering auth methods, public JWKS, grant types, exclusive sender-binding flags, mTLS and federated bindings, lifecycle status, quotas, delegation and ID-JAG targets, and `authorization_details_types`, guarded by `CHECK` constraints matching `Client::build`.
- `trusted_issuer`: Durable external workload federation policies (`TrustedIssuers` and `TrustedIssuerAdmin`) enforcing unique `id` and `issuer_url`, exclusive `jwks_uri` or static JWKS, verify-only algorithm allowlists, authorized grants, subject rules, and replay policies.
- `principal` and `credential`: Durable principals and Argon2id PHC verifiers (`PrincipalLookup`, `CredentialStore`, and `PrincipalAdmin`), seeded idempotently from TOML at startup and mutated atomically via `/admin/v1/principals`.
- `principal_totp`, `principal_recovery_code`, and `principal_passkey`: Backing tables for `TotpStore` and `PasskeyStore`, storing TOTP secrets with monotonic `last_used_step`, hashed recovery codes, and passkey COSE public keys with monotonic `sign_count`.
- `audit_event`: Append-only security audit log (`AuditSink`) with monotonic `BIGINT GENERATED ALWAYS AS IDENTITY` sequence numbers and a `BEFORE UPDATE OR DELETE` immutability trigger.
- `acme_account`, `acme_certificate`, and `acme_challenge`: Encrypted multi-replica ACME state tables (`AES-256-GCM` with `HKDF-SHA256` subkeys and `(issuer, table, key)` AAD) with atomic compare-and-swap renewal leases.

All timestamps store Unix milliseconds (`BIGINT`), and all codes, PAR handles, sessions, recovery codes, replay `jti` keys, refresh tokens, and access-token `jti` records store domain-separated SHA-256 hashes (`BYTEA`).

### Revocation Latency Model

Access tokens are signed JWTs (`ES256`, `Ed25519`, `ES384`, or `ML-DSA`) tracked by `jti` digest in `grant_token`, so revocation operates on two documented tiers. Revocation takes effect immediately after commit on `POST /oauth2/token` refresh rotation, `POST /oauth2/introspect`, and `/oauth2/userinfo`. For resource servers that perform offline JWKS verification without calling `/oauth2/introspect`, revocation latency is bounded by `access_token_lifetime_seconds` (or per-client override). See [Revoke and Introspect Tokens](../how-to/revoke-and-introspect-tokens.md) for operational guidance.

### Key Management Model

`FileKeys` loads unencrypted PKCS#8 `P-256` (`ES256`), `Ed25519` (RFC 9864), `P-384` (`ES384`), and RFC 9881 `ML-DSA` (`ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`) PEM files for `keys.active` and optional `keys.verify_only` (up to 16 entries). It enforces mode `0600` (waiving only the committed fixture thumbprint when `keys.accept_fixture_key = true`), maintains an atomic `RwLock<Arc<KeyRingSnapshot>>`, and reloads atomically on Unix `SIGHUP` or `/admin/v1/keys/*` while enforcing `retire_at = deactivated_at + longest_token_lifetime` in memory and PostgreSQL ([ADR 0006](../adr/0006-sign-tokens-with-ecdsa-ed25519-and-ml-dsa-using-atomic-key-rotation.md)).

```mermaid
stateDiagram-v2
    [*] --> Staged : Stage key in JWKS
    [*] --> Active : Load keys.active at startup
    Staged --> Active : Promote via SIGHUP or admin API
    Staged --> Retired : Retire unused staged key
    Active --> VerifyOnly : Demote on replacement (sets retire_at)
    VerifyOnly --> Retired : Retire after retire_at elapses
    Retired --> [*]
```

PostgreSQL deployments enforce this monotonic lifecycle strictly and refuse to reactivate a `VerifyOnly` key, whereas in-memory deployments permit rolling a `VerifyOnly` key back to `Active` before retirement. See [Rotate Signing Keys](../how-to/rotate-signing-keys.md) for the staged rollover and rollback procedures.

### Security Audit Trail

Security events are returned as domain values inside `Decision<T>.audit`, emitted as structured JSON on standard output, and persisted append-only through `AuditSink` (`MemoryAuditSink` or PostgreSQL `audit_event`). Every `AuditEvent` carries domain identifiers or closed enums and zero attacker-supplied strings. See [Domain Model](domain-model.md) for the complete event catalog.

### Resource Bounds and Testing Strategy

Every network listener, credential pool, outbound client, and in-memory adapter enforces hard resource ceilings; exact numeric limits live in [Runtime Connection and Memory Bounds](../reference/http-endpoints.md#runtime-connection-and-memory-bounds), and fault behaviors live in [Operational Failure Analysis](../reference/failure-analysis.md):

- **Inbound transport and HTTP/2:** Caps concurrent TLS connections (`server.max_connections` and `mtls.max_connections`), handshake and first-head deadlines, idle and maximum connection lifetimes, concurrent streams, header lists, frame sizes, and `POST` body size and duration.
- **Argon2id credential pool:** Isolates memory-hard password verification behind a bounded 4-permit blocking pool with a fixed acquisition timeout so credential stuffing cannot exhaust server memory.
- **Outbound SSRF-pinned fetches:** Bounds request duration, outbound concurrency, response body sizes, client certificate chain depth, cache cardinalities, and per-host circuit breakers for external JWKS and opt-in CIMD resolution.
- **Per-peer rate limits and in-memory stores:** Applies sharded socket-IP `[rate_limit]` buckets, post-authentication per-client `MemoryQuotaLimiter` windows, and sweep-then-refuse entry caps across all in-memory adapters.

Layered verification suites protect the system:

- Unit and `proptest` property tests on every parser and state machine (`cargo xtask gate`).
- Offline Wycheproof `P-256` and `Ed25519` attack-derived vectors plus FIPS 180-4, FIPS 202, FIPS 204, RFC 6238 TOTP, RFC 7515 RSA verification, and RFC 9449 and RFC 9964 thumbprint vectors in `carozo-crypto` and `carozo`.
- Concurrent aggregate load tests, release-mode in-memory and multi-replica PostgreSQL 18 benchmarks, and end-to-end verification of Kubernetes, OTLP, reconciliation, workload federation, mTLS, MCP authorization, and OpenSSL 3.5+ hybrid post-quantum TLS (`cargo xtask load`, `cargo xtask verify-postgres`, `cargo xtask verify-cloud-scale`, `cargo xtask verify-interop`, and `cargo xtask verify-all`).
- Shared async port conformance suites in `persica-testkit` running against both in-memory and PostgreSQL adapters.
- RFC known-answer vectors, offline OpenID Connect conformance with `openidconnect 4.1.0` differential checks, and offline `protoc` plus live `grpcurl` gRPC interop (`cargo xtask verify-interop`).
- Named adversarial corpus paired with 22 deterministic parser, wire, TLS, Proto3, gRPC, `traceparent`, and static `override.css` fuzz harnesses (`cargo xtask fuzz`), plus automated fault-injection tests (`failure_modes`).

## Recorded Architecture Decisions

Durable architectural decisions live exclusively in the [Architecture Decision Records](../adr/README.md) directory. Records cover six strict categories: dependencies, core-to-adapter boundaries, storage, transport, and key choices, protocol deviations, security tradeoffs, and deferred scope. Rejected third-party crates live in [Dependencies Reference](../reference/dependencies.md).

## Quality Requirements and Performance Targets

Latency variance matters more than peak throughput because the server sits on the authorization critical path. The table below defines the architectural acceptance targets and their design rationale; verified release-mode measurements across in-memory and live PostgreSQL 18 workloads live exclusively in [Performance Benchmarks](../reference/benchmarks.md) (reproduced with `cargo xtask load`).

| Measurement | Architectural target | Design rationale and verification method |
| --- | --- | --- |
| Token issuance latency, p50 | Under 3 ms | Keeps authorization-code exchange, refresh rotation, and service issuance off the user-visible critical path (`cargo xtask load`). |
| Token issuance latency, p99 | Under 15 ms | Bounds tail latency under atomic row locks, signing, and durable audit emission (`cargo xtask load`). |
| PAR push latency (`POST /oauth2/par`) | Under 3 ms p50, under 15 ms p99 | Prevents mandatory PAR from adding noticeable round-trip latency before browser redirects (`cargo xtask load`). |
| ES256 verification | Over 1,000 ops/s per core | Ensures pure-Rust `p256` verification clears high-rate token introspection and assertion workloads without C assembly. |
| Ed25519 verification | Over 5,000 ops/s per core | Confirms pure-Rust `ed25519-dalek` throughput for high-frequency service and workload assertions. |
| Argon2id verification | Bounded concurrency and memory | Caps peak password-hashing RAM through the 4-permit blocking pool at the OWASP floor ([ADR 0008](../adr/0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md)). |
| Decision audit overhead | Negligible relative to crypto | Guarantees that constructing `Decision<T>` and `AuditTrail` values never bottlenecks signing or verification. |
| JWKS response latency, cache hit | Under 100 µs | Serves atomically cached public key snapshots from memory under high resource-server polling (`cargo xtask load`). |
| Resident memory at rest | Under 50 MB | Preserves small container footprints for single-trust-domain deployments (`cargo xtask load`). |
| Resident memory per idle connection | Under 64 KB | Bounds memory growth across long-lived TLS 1.3 and HTTP/2 keep-alive pools (`server.max_connections`). |
| Startup to ready | Under 500 ms | Supports fast stateless replica rollouts and container readiness checks (`GET /readyz`). |

## Technical Risks and Open Questions

The following active risks, operational constraints, and accepted trade-offs govern the current architecture. Security threats, adversary models, and residual risk boundaries live in [Threat Model](threat-model.md).

| Risk or trade-off | Impact | Mitigation and status |
| --- | --- | --- |
| `sqlx` 0.9.1 pins MSRV at `1.94.0` | Toolchain upgrades move in lockstep with the driver. | Isolated inside `crates/persica-server/src/postgres/`; `rust-toolchain.toml` pins `1.94.1`. |
| `sqlx` `tls-none` in default build | No native TLS inside the database driver in the pure-Rust build. | Startup refuses non-loopback cleartext TCP PostgreSQL URLs unless `store.allow_insecure_tcp = true`, paired with a Kubernetes 1.29 `pg-tls-sidecar` mTLS topology ([ADR 0003](../adr/0003-persist-state-in-postgresql-with-explicit-migrations-and-loopback-guard.md)). |
| Internal `persica-tls` TLS 1.3 `CryptoProvider` maintenance | Contributors maintain the narrow `rustls` trait glue directly instead of a third-party adapter. | Built solely over audited RustCrypto and dalek crates with native `SigningKey::public_key()`, hybrid ML-KEM, OpenSSL 3.5+ interop, and deterministic fuzzing ([ADR 0004](../adr/0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md)). |
| TOTP-before-Argon2id latency signal on enrolled accounts | Checking TOTP before acquiring an Argon2id permit produces a faster refusal than full password verification. | Mitigated per [ADR 0008](../adr/0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md) by unified `AttemptLimiter` lockouts, per-peer `[rate_limit]`, and one uniform `SigninOutcome::Refused` page. |
| TOTP shared secrets stored without application-layer AEAD | Reading the PostgreSQL `principal_totp` table discloses TOTP shared secrets unless the database layer is protected. | Accepted trade-off: TOTP secrets use zeroizing `Secret<Vec<u8>>` in memory, passkeys store only public keys, and recovery codes store only SHA-256 digests. Operators protect PostgreSQL with disk encryption, network isolation, and mode-`0600` backups. |
| Published sustained benchmarks measured on `aarch64-darwin` | Linux kernel scheduling and container storage latencies can differ slightly from the `arm64` macOS baseline. | Linux hosts reproduce the identical in-memory and PostgreSQL 18 suite with `nix develop -c cargo xtask load`, and [Performance Benchmarks](../reference/benchmarks.md) records the hardware baseline and Linux OCI artifact sizes. |
| `openidconnect 4.1.0` dev ignores in `deny.toml` | Development-only `persica-testkit` dependencies retain `RUSTSEC-2023-0071`, `RUSTSEC-2026-0543`, and duplicate-version skips. | Release binaries link none of these development crates; keeping differential client tooling inside unpublished `persica-testkit` isolates them from release targets. |
| Kubelet with HTTP/2 probes disabled | HTTPS `httpGet` probe fails ALPN handshake. | Standard kubelets negotiate `h2`; `tcpSocket` is the documented fallback ([ADR 0004](../adr/0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md)). |
| HTTP/2 trickle on subsequent request heads | A slow peer can tie up a connection after the first request head. | Bounded by first-head and body deadlines, idle timeout, maximum connection lifetime, and HTTP/2 keep-alive probes. |

No open architectural questions remain. Headless administrative isolation ([ADR 0013](../adr/0013-provide-headless-admin-surface-bounded-proto3-grpc-and-reconciler.md)), offline verification gating ([ADR 0014](../adr/0014-export-bounded-zero-sdk-telemetry-and-run-offline-verification-gates.md)), and static UI asset delivery ([ADR 0015](../adr/0015-serve-static-ui-assets-conditional-passkeys-and-anti-phishing-consent.md)) are decided and implemented.

## Domain and Technical Glossary

All domain terms (`Issuer`, `Instance`, `Client`, `Principal`, `Grant`, `Session`, `Parked request`, `Audit event`, `Scope`, `Audience`, `Capability`, `Outcome`, and `Fault`) are defined exclusively in [Domain Model](domain-model.md). The table below defines non-domain technical acronyms used in this document.

| Acronym | Expansion and usage |
| --- | --- |
| ACME | Automated Certificate Management Environment (RFC 8555), implemented in pure Rust inside `persica-server` with RFC 8737 `TLS-ALPN-01` validation. |
| ACR | Authentication Context Class Reference (`urn:carozo:acr:1` or `urn:carozo:acr:2`) emitted on OpenID Connect ID tokens and interactive `at+jwt` access tokens. |
| AKP | Algorithm Key Pair (`kty: "AKP"`, RFC 9964), the JSON Web Key representation used for `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` public keys. |
| ALPN | Application-Layer Protocol Negotiation, restricted to `h2` for application traffic and `acme-tls/1` for ACME validation probes on the public TLS 1.3 listener. |
| AMR | Authentication Methods References (RFC 8176 closed set: `pwd`, `otp`, `hwk`, `user`, `mfa`) emitted on ID tokens and interactive `at+jwt` access tokens. |
| ARI | ACME Renewal Information (RFC 9773), queried by `persica-server` to schedule certificate renewals ahead of CA-indicated revocation or load windows. |
| CAS | Compare-and-Swap, used for atomic refresh-token family rotation, monotonic TOTP step updates, and multi-replica PostgreSQL ACME renewal leases. |
| CBOR | Concise Binary Object Representation (RFC 8949), decoded linearly in `carozo::cbor` for WebAuthn payloads. |
| CIMD | Client ID Metadata Documents (`draft-ietf-oauth-client-id-metadata-document`), enabling opt-in HTTPS URLs as `client_id` values resolved via `ClientMetadataResolver`. |
| COSE | CBOR Object Signing and Encryption (RFC 9052 and RFC 9053), parsed in `carozo::cose` for `ES256` and `Ed25519` passkeys. |
| CORS | Cross-Origin Resource Sharing, admitted for exact registered origins on public protocol routes only. |
| CSP | Content Security Policy enforcing `style-src 'self'` and zero inline `<script>` or `<style>` tags on every HTML page, adding `script-src 'self'; connect-src 'self'` on WebAuthn pages only ([ADR 0015](../adr/0015-serve-static-ui-assets-conditional-passkeys-and-anti-phishing-consent.md)). |
| DPoP | Demonstrating Proof-of-Possession (RFC 9449), binding access and public-client refresh tokens to sender keys via `cnf.jkt` and stateless HMAC-SHA256 `DPoP-Nonce` rotation. |
| ID-JAG | Identity Assertion JWT Authorization Grant (`draft-ietf-oauth-identity-assertion-authz-grant`), signed `oauth-id-jag+jwt` assertions exchanged across Enterprise IdP and Resource AS trust domains. |
| JOSE | JSON Object Signing and Encryption (RFC 7515 through RFC 7519). |
| JWK / JWKS | JSON Web Key and JSON Web Key Set, published at `/oauth2/jwks` and registered per client for `private_key_jwt`. |
| MCP | Model Context Protocol (`2026-07-28` authorization profile combining RFC 9728, CIMD, PAR, PKCE `S256`, RFC 8707, RFC 9396, RFC 9470, and DPoP). |
| ML-DSA | Module-Lattice-Based Digital Signature Algorithm (FIPS 204 and RFC 9964), supported at parameter sets `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`. |
| ML-KEM | Module-Lattice-Based Key-Encapsulation Mechanism (FIPS 203 and RFC 10024), used in hybrid TLS 1.3 key exchange (`X25519MLKEM768` and `SecP384r1MLKEM1024`). |
| MSRV | Minimum Supported Rust Version (`1.94` for this workspace). |
| mTLS | Mutual Transport Layer Security (RFC 8705), terminated on the optional dedicated `[mtls]` TLS 1.3 listener for `tls_client_auth`, `self_signed_tls_client_auth`, and `cnf.x5t#S256` token binding. |
| NHI | Non-Human Identity, covering service accounts, cloud workloads, SPIFFE identities, and short-lived automation clients governed through lifecycle status, TTLs, and quotas. |
| OTLP | OpenTelemetry Protocol, exported boundedly over HTTP/2 (`grpc` or `http`) by `persica-server::telemetry` with W3C `traceparent` propagation. |
| PAR | Pushed Authorization Requests (RFC 9126), served at `POST /oauth2/par` and consumed once at `GET /oauth2/authorize`. |
| PHC | Password Hashing Competition string format used for stored Argon2id verifiers. |
| PKCE | Proof Key for Code Exchange (RFC 7636), mandatory with `S256` for every client. |
| RAR | Rich Authorization Requests (RFC 9396), structured `authorization_details` JSON permissions parsed with bounded unique-key validation and subset downscoping. |
| SPIFFE | Secure Production Identity Framework for Everyone (`spiffe://<trust-domain>/<path>`), verified through per-trust-domain X.509-SVID bundles or federated JWT-SVIDs. |
| SSRF | Server-Side Request Forgery, mitigated on outbound external JWKS and CIMD fetches via single-resolution DNS pinning, global-unicast IP filtering, and `3xx` redirect refusal. |
| TOTP | Time-Based One-Time Password (RFC 6238), 6-digit 30-second codes with HMAC-SHA1 or HMAC-SHA256. |
