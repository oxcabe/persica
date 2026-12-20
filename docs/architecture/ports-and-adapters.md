# Ports and Adapters

This document defines when a port earns its existence, the rules that govern every port contract, the implemented driving and driven port catalogues, and how the boundary is enforced. [System Architecture](architecture.md) holds the overall system design, [Domain Model](domain-model.md) owns the vocabulary and aggregates, and [Threat Model](threat-model.md) documents the trust boundaries and security controls.

PostgreSQL is the first and only production storage adapter. Ports exist to enforce the core purity boundary and make every invariant testable in memory, not to prepare for a second database vendor.

## When a Port Exists

A port exists only when it satisfies at least one of three tests. A boundary that fails all three tests is a pass-through layer that increases complexity without hiding information.

1. **The compiler must prevent a dependency.** The protocol core cannot reach a database driver, socket, or entropy source, so those capabilities arrive as traits.
2. **A second implementation ships.** Every driven port has an in-memory implementation exercised by unit, property, and conformance tests on every commit.
3. **The decision is reversible without touching callers.** Storage engines, key backends, and credential pools can swap behind the port without editing protocol use cases.

Do not add a port method because a hypothetical future backend might use it. Every method corresponds to an atomic domain transition needed by an implemented use case.

## Driving Ports and Driven Ports

The architecture separates inbound use cases from outbound capabilities because their dependency directions point opposite ways. Runtime calls flow from `persica-server` adapters into `carozo` driving ports and out through driven port traits, while compile-time dependencies point strictly inward toward `carozo`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/ports-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="../assets/ports-light.svg">
  <img src="../assets/ports-light.svg" alt="Ports and adapters diagram showing HTTP/2, gRPC, and CLI driving adapters invoking the sans-IO carozo core, which communicates through driven port traits to storage, key reload, outbound HTTP, and telemetry adapters">
</picture>

| Direction | Definition | Dependency direction |
| --- | --- | --- |
| Driving | One protocol use case (state machine) with a single public entry point in `carozo`. | The HTTP and gRPC adapters in `persica-server` (including `AdminControl`) depend on the driving port; the driving port never depends on any adapter. |
| Driven | One outbound capability trait declared in `carozo` and implemented by adapters in `persica-server` or doubles in `persica-testkit`. | Both `carozo` and `persica-server` depend on the trait; `carozo` never depends on any adapter. |

### Implemented Driving Ports

Each driving port receives a dedicated `Copy` capability context declared in `crates/carozo/src/caps.rs`. Every context passes only the narrow capabilities that its use case requires, returning `Result<Decision<T>, Fault>` or a read-only query value. On the isolated `[admin]` listener, `AdminControl` in `crates/persica-server/src/admin_control/` bridges both `/admin/v1/*` HTTP/JSON handlers (`admin_service/`) and opt-in unary gRPC handlers (`admin_grpc/`, serving [admin.proto](../../proto/persica/admin/v1/admin.proto)) into the administrative driving ports below.

| Driving port | Capability context | Fields held | Server transport surface |
| --- | --- | --- | --- |
| `discovery::discover` | `MetadataCaps` | `issuer`, `keys`, `scopes`, `policy`, `mtls_issuer`, `authorization_details_types` | Discovery rendering (`/.well-known/*`, reloaded on `SIGHUP` and client mutations) |
| `par::push` (`push_authorization_request`) | `ParCaps` | `now`, `policy`, `issuer`, `dpop_origin`, `clients`, `client_metadata`, `par`, `replay`, `entropy`, `dpop_nonce_key`, `presented_cert` | `POST /oauth2/par` (public and `[mtls]` listeners) |
| `authorize::begin` | `AuthorizeCaps` | `now`, `policy`, `issuer`, `clients`, `client_metadata`, `sessions`, `par`, `entropy` | `GET /oauth2/authorize` (direct or PAR `request_uri`, with optional RFC 8707 `resource`, RFC 9470 `acr_values`, and RFC 9396 `authorization_details`) |
| `signin::submit` | `SigninCaps` | `now`, `policy`, `issuer`, `principals`, `credential_store`, `totp`, `credentials`, `sessions`, `attempts`, `entropy` | `POST /oauth2/authorize` (sign-in form with optional `totp` and RFC 9470 step-up enforcement) |
| `authorize::inspect_consent` | `ConsentInspectCaps` | `now`, `issuer`, `sessions` | `GET /oauth2/authorize/consent` (read-only post-passkey consent inspection from `__Host-persica-session` and `__Host-persica-correlator` cookies without consuming the parked handle) |
| `authorize::decide` | `ConsentCaps` | `now`, `policy`, `issuer`, `clients`, `client_metadata`, `sessions`, `grants`, `entropy` | `POST /oauth2/authorize` (consent form) |
| `client_auth::authenticate_client` | `ClientAuthCaps` | `now`, `issuer`, `clients`, `client_metadata`, `replay`, `presented_cert` | Shared client authentication (`private_key_jwt`, HTTP Basic, `tls_client_auth`, `self_signed_tls_client_auth`, or public `client_id` including CIMD) |
| `token::exchange`, `token_exchange::exchange_token`, and `jwt_bearer::issue_jwt_bearer` | `TokenCaps` | `now`, `policy`, `issuer`, `dpop_origin`, `clients`, `client_metadata`, `grants`, `replay`, `signer`, `key`, `federation` (`FederationCaps`: `keys`, `trusted_issuers`, `external_keys`), `quota`, `entropy`, `dpop_nonce_key`, `presented_cert` | `POST /oauth2/token` (dispatcher plus RFC 8693 `token-exchange` with Leg 1 ID-JAG issuance and RFC 7523 section 2.1 `jwt-bearer` with Leg 2 ID-JAG exchange on public and `[mtls]` listeners) |
| `client_credentials::issue_client_credentials` (and non-federated `token::exchange` flows narrowed via `TokenCaps::core_caps`) | `CoreTokenCaps` | `now`, `policy`, `issuer`, `dpop_origin`, `clients`, `client_metadata`, `grants`, `replay`, `signer`, `key`, `quota`, `entropy`, `dpop_nonce_key`, `presented_cert` | `POST /oauth2/token` (`authorization_code`, `refresh_token`, and `client_credentials` on public and `[mtls]` listeners) |
| `revoke::revoke` and `introspect::introspect` | `TokenValidationCaps` | `now`, `issuer`, `clients`, `client_metadata`, `grants`, `replay`, `keys`, `presented_cert` | `POST /oauth2/revoke` and `POST /oauth2/introspect` (public and `[mtls]` listeners) |
| `userinfo::userinfo` | `UserinfoCaps` | `now`, `policy`, `issuer`, `dpop_origin`, `grants`, `replay`, `principals`, `keys`, `dpop_nonce_key`, `presented_cert` | `GET` and `POST /oauth2/userinfo` (public and `[mtls]` listeners) |
| `logout::{begin_logout, begin_logout_form, confirm_logout}` | `LogoutCaps` | `now`, `issuer`, `clients`, `client_metadata`, `sessions`, `keys`, `entropy` | `GET` and `POST /oauth2/session/end` |
| `totp::begin_enrollment` and `totp::confirm_enrollment` | `TotpEnrollCaps` | `now`, `policy`, `issuer`, `principals`, `totp`, `sessions`, `challenges`, `entropy` | `POST /oauth2/totp/enroll/begin` and `POST /oauth2/totp/enroll/confirm` |
| `webauthn::begin_registration` and `webauthn::finish_registration` | `WebAuthnEnrollCaps` | `now`, `policy`, `webauthn`, `principals`, `passkeys`, `sessions`, `challenges`, `entropy` | `POST /oauth2/webauthn/enroll/options` and `POST /oauth2/webauthn/enroll/finish` |
| `webauthn::begin_authentication` and `webauthn::finish_authentication` | `WebAuthnAuthCaps` | `now`, `policy`, `issuer`, `webauthn`, `principals`, `passkeys`, `sessions`, `challenges`, `attempts`, `entropy` | `POST /oauth2/webauthn/authenticate/options` and `POST /oauth2/webauthn/authenticate/finish` |
| `admin::{register_client, put_client, update_client_jwks, delete_client, get_client, list_clients}` | `AdminClientsCaps` | `now`, `clients`, `admin`, `grants` | `/admin/v1/clients*` (including `PUT /admin/v1/clients/{client_id}`) and `AdminService` client RPCs (`CreateClient`, `PutClient`, `GetClient`, `ListClients`, `DeleteClient`, `UpdateClientJwks`) via `AdminControl` |
| `admin::set_client_status` | `AdminClientStatusCaps` | `now`, `admin`, `grants` | `PUT /admin/v1/clients/{client_id}/status` and `AdminService/SetClientStatus` via `AdminControl` |
| `admin::{register_trusted_issuer, put_trusted_issuer, delete_trusted_issuer, get_trusted_issuer, list_trusted_issuers}` | `AdminTrustedIssuersCaps` | `now`, `issuers`, `admin` | `/admin/v1/trusted-issuers*` and `AdminService` trusted issuer RPCs (`CreateTrustedIssuer`, `PutTrustedIssuer`, `GetTrustedIssuer`, `ListTrustedIssuers`, `DeleteTrustedIssuer`) via `AdminControl` |
| `admin::{register_principal, put_principal, delete_principal, get_principal, list_principals, list_factors, delete_passkey, delete_totp}` | `AdminPrincipalsCaps` | `now`, `principals`, `admin`, `totp`, `passkeys`, `sessions`, `grants` | `/admin/v1/principals*` (including `PUT /admin/v1/principals/{principal_id}`) and `AdminService` principal and factor RPCs (`CreatePrincipal`, `PutPrincipal`, `GetPrincipal`, `ListPrincipals`, `DeletePrincipal`, and factor RPCs) via `AdminControl` |
| `admin::clear_lockout` | `AdminLockoutCaps` | `attempts` | `DELETE /admin/v1/lockouts/{principal_name}` and `AdminService/ClearLockout` via `AdminControl` |
| `admin::query_audit` | `AdminAuditCaps` | `audit` | `GET /admin/v1/audit` and `AdminService/QueryAudit` via `AdminControl` |

## Interface Rules

The following interface rules govern every driven port trait. Each rule eliminates a concrete boundary defect.

1. **Name the port after the capability, not a table.** `Grants` names the domain capability; `TokenRepository` leaks storage layout.
2. **Speak the domain, never a driver or wire type.** A method takes owned `ClientId` (`fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>>`) and returns domain values, never driver types (even re-exported ones) or raw wire payloads.
3. **Return closed domain outcomes, reserving `Err(Unavailable)` for infrastructure outages.** Replay, unknown codes, and duplicate creations are normal protocol states returned inside `Ok(...)`, never collapsed into `Option` or disguised as outages.
4. **Declare atomicity for every mutating method.** State the guarantee (for example, single-use redemption under concurrent callers), never the mechanism (locks, upserts, or SQL statements).
5. **Never pass a transaction handle across a port.** If two writes must commit together, expose one port method that performs both atomically.
6. **Keep every read keyed or bounded.** Never declare `all()` or an unbounded `list()`.
7. **Ship an in-memory implementation and shared async conformance suite first.** Place the shared async suite in `persica-testkit` (running on a real async runtime, never a `Waker::noop()` spin-loop), served in-memory adapters in `persica-server/src/memory/`, and test-only doubles in `persica-testkit`.
8. **State the security invariant in the interface doc comment.** Explain what the method guarantees against misuse rather than repeating its parameter names.
9. **Take `&self`, never `&mut self`.** Connection pools and lock-guarded maps are concurrency-safe shared handles; `&mut self` would serialize handlers unnecessarily.
10. **Require `Send + Sync` on every port trait.** Capability contexts hold `&dyn Port`, so `Send + Sync` keeps spawned handler futures `Send`.
11. **Name no technology in the signature or doc comment.** Zero database engines, file formats, wire protocols, HTTP headers, or vendors appear in port contracts.

### Erased Async Future Shape

Methods returning `async fn` or `impl Future` are not dyn-compatible, and capability contexts hold `&dyn Port`. Every port method therefore returns an erased future alias without requiring `async-trait`:

```rust
pub type PortFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, Unavailable>> + Send + 'a>>;

pub trait ClientLookup: Send + Sync {
    fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>>;
}
```

Taking owned domain values (`ClientId`, `CodeHash`, `SessionHash`) keeps the returned future borrowing only `&self` and avoids multi-lifetime friction at call sites. Generic methods and `Self`-returning methods are forbidden because they break dyn compatibility.

## Driven Port Catalogue

Focused driven ports ship in `crates/carozo/src/port.rs` per [ADR 0002](../adr/0002-split-driven-ports-for-least-authority-and-atomic-transitions.md). One concrete `PostgresStore` struct backs PostgreSQL mode, while dedicated in-memory adapters back memory mode.

| Port | Capability | Mutating operations and atomicity | Implementations |
| --- | --- | --- | --- |
| `ClientLookup` | Read-only registered client lookup by exact `ClientId`. | None. | `MemoryClientRegistry` (`RwLock<BTreeMap>`, 4,096 cap); `PostgresStore` `client` table; test doubles (`persica-testkit`) |
| `ClientMetadataResolver` | Read-only dynamic Client ID Metadata Document resolution by exact HTTPS `ClientMetadataUrl` and explicit `now`, returning `ClientMetadataResolution` (`Resolved`, `NotFound`, or `Rejected(CimdRejectionReason)`). | None (outbound fetch, positive and negative caching, singleflight coalescing, and per-host circuit breaking owned by adapter). | `DisabledClientMetadataResolver` (default fail-closed zero-IO adapter); `HttpClientMetadataResolver` (256 positive, 512 negative cache entries, 5-failure 30s circuit breaker over SSRF-pinned `outbound_http` in `persica-server::client_metadata`); test doubles (`persica-testkit`) |
| `ClientAdmin` | Register, idempotently replace, rotate public JWKS, update lifecycle status, delete, and list clients in bounded keyset pages. | `register` (atomic create with explicit `now` returning `Creation`), `put` (atomic create or replace with explicit `now` returning `ClientPutOutcome`), `update_client_jwks` (atomic replacement returning `JwksUpdateOutcome`), `set_status` (atomic `Active`/`Suspended` transition with explicit `now` returning `StatusUpdateOutcome`), and `delete` (atomic remove returning `Deletion`). | `MemoryClientRegistry`; `PostgresStore` `client` table; test doubles (`persica-testkit`) |
| `TrustedIssuers` | Read-only external trusted issuer policy lookup by exact `ExternalIssuerUrl` (`find_by_issuer`) or `TrustedIssuerId` (`find_by_id`). | None. | `MemoryTrustedIssuerRegistry` (`RwLock`, 256 cap); `PostgresStore` `trusted_issuer` table; test doubles (`persica-testkit`) |
| `TrustedIssuerAdmin` | Register, idempotently replace, delete, and list external trusted issuer policies in bounded keyset pages while enforcing uniqueness of both `id` and `issuer_url`. | `register` (atomic create with explicit `now` returning `Creation`), `put` (atomic create or replace with explicit `now` returning `TrustedIssuerPutOutcome`), and `delete` (atomic remove returning `Deletion`). | `MemoryTrustedIssuerRegistry`; `PostgresStore` `trusted_issuer` table; test doubles (`persica-testkit`) |
| `ExternalKeyDirectory` | Resolve validated verify-only `ExternalKeySet` material for one `TrustedIssuer` under `KeyFetchMode::Cached` or `KeyFetchMode::RefreshOnUnknownKey` using explicit `now`. | None (read-through cache, bounded singleflight refresh, and `no-store` handling owned by adapter). | `CachedExternalKeyDirectory` (64-issuer cache, bounded singleflight coalescing, explicit-time refresh cooldown over SSRF-pinned `outbound_http` in `persica-server::external_keys`); test doubles (`persica-testkit`) |
| `QuotaLimiter` | Enforce post-authentication per-`ClientIdentifier` token issuance budgets in fixed 60-second windows using explicit `now`. | `check_token_issuance` (atomic increment and limit evaluation returning `QuotaOutcome`). | `MemoryQuotaLimiter` (process-local per-replica limiter with 16 `RandomState`-sharded buckets and 4,096 tracked clients in `persica-server::memory::quota_limiter`); test doubles (`persica-testkit`) |
| `PrincipalLookup` | Read-only principal lookup by exact name (`resolve`) or subject (`find`) without exposing credentials. | None. | `MemoryPrincipalDirectory` (`RwLock`, 16,384 cap); `PostgresStore` `principal` table; test doubles (`persica-testkit`) |
| `CredentialStore` | Read active Argon2id password verifier for one principal. | None. | `MemoryPrincipalDirectory`; `PostgresStore` `credential` table; test doubles (`persica-testkit`) |
| `TotpStore` | Manage RFC 6238 TOTP factors, non-secret `totp_summary` queries, monotonic time steps, and hashed single-use recovery codes. | `set_totp` (atomic factor and recovery-code replace), `consume_totp_step` (atomic monotonic CAS), `consume_recovery_code` (atomic single-use delete), and `delete_totp` (atomic cascade remove). | `MemoryPrincipalDirectory`; `PostgresStore` `principal_totp` and `principal_recovery_code` tables; test doubles (`persica-testkit`) |
| `PasskeyStore` | Manage enrolled WebAuthn resident passkey credentials and monotonic signature counters. | `register_passkey` (atomic create), `update_passkey_sign_count` (atomic monotonic CAS rejecting clones), and `delete_passkey` (atomic principal-scoped remove). | `MemoryPrincipalDirectory`; `PostgresStore` `principal_passkey` table; test doubles (`persica-testkit`) |
| `PrincipalAdmin` | Register principals with initial credentials, idempotently create or update principals while preserving enrolled factors, delete principals atomically across all factors, and list principals in bounded keyset pages. | `register` (atomic principal and credential create with explicit `now`), `put` (atomic create or update with explicit `now` returning `PrincipalPutOutcome`, preserving the existing credential when `verifier` is `None` on update), and `delete` (atomic cascade remove). | `MemoryPrincipalDirectory`; `PostgresStore` `principal` and `credential` tables; test doubles (`persica-testkit`) |
| `CredentialCheck` | Verify a submitted password against a stored verifier under adapter-owned concurrency bounds. | None. Returns closed `Verdict` (`Matched`, `Rejected`, `Busy`, `Unusable`). | `BlockingCredentialCheck` (4-permit blocking pool, 100 ms wait in `persica-server`); `MemoryCredentialCheck` (`persica-testkit`) |
| `AttemptLimiter` | Count failed sign-in attempts (password, TOTP, recovery code, and passkey) and apply configurable `[lockout]` policy (`max_attempts`, `window`, `lockout_duration`). | `attempt` (atomic increment and limit evaluation) and `clear`. | `MemoryAttemptLimiter` (4,096-entry cap); `PostgresStore` atomic upsert on `attempt_window` |
| `Sessions` | Hold parked authorization requests (`ClientIdentifier`, `dpop_jkt`, OIDC `nonce`, `auth_time`, `AuthStrength`, optional RFC 9470 `required_acr`, optional RFC 9396 `AuthorizationDetails`) and authenticated browser sessions (`SessionHash`). | `park` (explicit `now`), `parked_sign_in_requirements` (read-only returning `ParkedSignInStatus`), `parked_consent` (read-only parked consent inspection without consuming the handle), `lookup` (read-only), `admit` (atomic sign-in consume, `required_acr` check returning `Retrieved::InsufficientAcr` without creating a session when unmet, session create, and consent park via `AdmissionRequest`), `consume`, `touch`, `destroy` (atomic removal returning `Recognized`), and `destroy_by_principal` (idempotent atomic bulk removal returning the count of destroyed sessions). | `MemorySessions` (16,384 caps each for parked requests and sessions; sweep-then-refuse via explicit `now`); `PostgresStore` transactions on `parked_request` and `session` |
| `ChallengeStore` | Hold short-lived single-use interactive TOTP enrollment and WebAuthn ceremony challenges (`PendingChallenge`). | `store_challenge` (atomic insert with explicit `now` returning `Creation`) and `consume_challenge` (atomic single-use removal). | `MemoryChallengeStore` (16,384 cap; dedicated lock); `PostgresStore` `auth_challenge` table |
| `ParStore` | Hold hashed single-use Pushed Authorization Requests (`ParHandleHash` and `PushedAuthorization`, keyed to `ClientIdentifier`). | `store_par` (atomic insert with explicit `now` returning `Creation`) and `consume_par` (atomic `ClientIdentifier`-bound single-use removal returning `ParLookup`). | `MemoryParStore` (16,384 cap; dedicated lock); `PostgresStore` single-statement `DELETE ... RETURNING` on `par_request` |
| `Grants` | Hold the grant aggregate (keyed by `ClientIdentifier`), single-use authorization codes, OIDC `nonce`, `auth_time`, `AuthStrength`, optional RFC 9396 `AuthorizationDetails` (supporting empty `Scope` per RFC 9396 section 3.1), mutually exclusive DPoP `dpop_jkt` or mTLS `cert_thumbprint` sender bindings, RFC 8693 `ActorChain`, non-interactive `client_credentials`, `token_exchange`, and `jwt_bearer` grants, and refresh token families. | `create`, `redeem` (atomic single-use CAS), `issue`, `issue_client_token`, `rotate` (atomic refresh CAS plus DPoP or `cert_thumbprint` check, RAR subset check, and replay revocation), `resolve`, `revoke` (idempotent), `revoke_by_client` (idempotent atomic bulk revocation by `ClientIdentifier` returning the count of revoked grants), and `revoke_by_principal` (idempotent atomic bulk revocation of principal-subject grants returning the count of revoked grants). | `MemoryGrants` (16,384 grant and 65,536 token caps); `PostgresStore` row-locked (`FOR UPDATE`) transactions on `"grant"`, `grant_code`, and `grant_token` (indexed by `idx_grant_active_client`) |
| `ReplayStore` | Track single-use `private_key_jwt` assertion, DPoP proof, and external federated assertion replay digests (`ReplayJtiHash`) until expiry. | `consume_replay_jti` (atomic single-use insertion returning `ReplayOutcome`). | `MemoryReplayStore` (65,536 cap; dedicated lock); `PostgresStore` single-statement atomic upsert on `replay_jti` |
| `AuditSink` | Persist ordered `AuditTrail` records append-only and answer bounded keyset queries (`AuditQuery` returning `AuditPage`). | `record` (atomic ordered append of every event in one `AuditTrail`). | `MemoryAuditSink` (16,384-record ring); `PostgresStore` `audit_event` table guarded by a `BEFORE UPDATE OR DELETE` immutability trigger |
| `RandomSource` | Synchronous byte-filling source wrapped by `Copy` core `Entropy`. | None. Fills caller-supplied byte slices synchronously via `fill(&self, dst: &mut [u8]) -> Result<(), Unavailable>`. | `SystemRandomSource` (`getrandom` in `persica-server`); opt-in `MemoryRandomSource` counter for tests and isolated development |
| `Signer` | Produce a cryptographic signature over exact input bytes for a named key (`ES256`, `Ed25519`, `ES384`, or `ML-DSA`). | None. Uses deterministic RFC 6979 (`ES256`, `ES384`) and RFC 8032 (`Ed25519`) signing, and FIPS 204 hedged signing for `ML-DSA`. | `FileKeys` (multi-key PKCS#8 `P-256`, `Ed25519`, `P-384`, and `ML-DSA` PEM ring in `persica-server::keys`); fixture doubles (`persica-testkit`) |
| `KeyDirectory` | Publish the active, staged, and verify-only public verification key set. | None. Atomically swapped on Unix `SIGHUP` and `/admin/v1/keys/*` alongside `/oauth2/jwks` and discovery metadata. | `FileKeys` (`persica-server::keys`); fixture doubles (`persica-testkit`) |

Key boundary notes:

- `signin::submit` calls `AttemptLimiter::attempt` before `PrincipalLookup::resolve` so exhausted windows never become an account enumeration oracle.
- `Entropy` (`carozo`) wraps synchronous `RandomSource::fill` so code outside `carozo` cannot forge minted domain newtypes (`SessionId`, `ParkedHandle`, `CsrfToken`, `GrantId`, `AuthorizationCode`, `TokenId`, `RefreshToken`, `ChallengeId`, `TotpSecret`, `RecoveryCode`, `WebAuthnChallenge`, and `ParRequestUri`).
- `AttemptLimiter` owns all lockout mutations independently from `PrincipalAdmin` entity management, counting password, TOTP, recovery-code, and passkey failures uniformly.
- `AuditSink` failures are logged and metered (`persica_audit_sink_errors_total`) without altering protocol outcomes, and `carozo` never calls `AuditSink::record` during protocol use cases.
- Per [ADR 0002](../adr/0002-split-driven-ports-for-least-authority-and-atomic-transitions.md), splitting `ClientLookup`/`ClientAdmin`, `TrustedIssuers`/`TrustedIssuerAdmin`, `PrincipalLookup`/`CredentialStore`/`TotpStore`/`PasskeyStore`/`PrincipalAdmin`, `Sessions`/`ChallengeStore`/`ParStore`, and `Grants`/`ReplayStore` enforces compile-time least authority across capability contexts while keeping one physical `PostgresStore` deployment and atomic cascade deletion.
- Per [ADR 0011](../adr/0011-federate-cloud-workloads-with-ssrf-pinned-jwks-and-post-auth-quotas.md), `ExternalKeyDirectory` isolates outbound SSRF-pinned JWKS fetching, caching, singleflight coalescing, and cooldown enforcement outside `carozo`, while `QuotaLimiter` executes strictly after cryptographic client authentication and `ClientAdmin::set_status` plus `Grants::revoke_by_client` preserve one-aggregate-per-port atomicity.
- Per [ADR 0012](../adr/0012-isolate-cimd-id-jag-rar-and-atomic-step-up-for-agentic-clients.md), `ClientMetadataResolver` isolates untrusted outbound CIMD resolution (`client_metadata` fault namespace) from local `ClientLookup` (`client_lookup` fault namespace), while `Sessions::admit` enforces `required_acr` atomically inside the admission transaction.
- Per [ADR 0015](../adr/0015-serve-static-ui-assets-conditional-passkeys-and-anti-phishing-consent.md), `authorize::inspect_consent` receives narrow `ConsentInspectCaps` (`now`, `issuer`, and `sessions`) to invoke read-only `Sessions::lookup` and `Sessions::parked_consent` without consuming parked consent handles or accessing client, grant, or entropy capabilities.

## Where a Port Does Not Belong

Knowing where to stop prevents shallow pass-through traits:

- **Time:** Pass `Timestamp` by value instead of a `Clock` trait.
- **Cryptographic primitives:** `carozo-crypto` is already a compiler-enforced crate boundary; tests execute real cryptographic code with test keys.
- **Configuration:** Read once at startup and pass `Policy` and `Issuer` inward as immutable values.
- **Diagnostics and telemetry:** Keep `tracing`, Prometheus `/metrics`, and bounded OTLP trace export (`telemetry`) exclusively in `persica-server`; logging or trace export inside `carozo` would introduce IO.
- **HTTP and gRPC transport:** Keep HTTP/2 parsing, Proto3 wire encoding (`proto_wire`), and HTML or JSON rendering in `persica-server`; inverting transport codecs would pull wire abstractions into `carozo`.

## The Audit Trail Contract

Security events are a core functional output rather than an optional log side effect. Returning `AuditTrail` as a value inside `Decision<T>` guarantees purity (zero IO in `carozo`), fidelity (the core knows the exact check that failed), and direct testability (tests assert on returned `AuditEvent` slices without mocks). Every server handler that invokes a driving port must emit the returned `AuditTrail`, and an emission failure is a server fault that never alters the protocol outcome.

## How the Boundary Is Enforced

Fail-closed checks keep the boundary real on every change:

1. `cargo xtask gate-deps` enforces cross-target equality (`--target all`) between `carozo` dependencies and [core-deps.allow](../../crates/xtask/core-deps.allow), verifies zero entropy crates across all features of `carozo` and `carozo-crypto`, and scans pure sources for ambient IO imports (Checks 1 through 3).
2. `cargo xtask gate-deps` scans every `carozo` file that declares a `pub trait` and rejects driver, runtime, crypto, and standard IO names that could leak through re-exports (Check 4). It also enforces zero C, assembly, or `regex` crates across `persica-server` (`--edges normal,build --target all`, Check 5), strictly HTTP/2-only inbound listeners with outbound HTTP/1.1 confined to `outbound_http.rs` (Check 6), and workspace publishability rules (Check 7).
3. Shared async conformance suites in `persica-testkit` execute on a real Tokio runtime against both served in-memory adapters (`persica-server/src/memory/`) and `PostgresStore`, proving behavioral equivalence across implementations.
