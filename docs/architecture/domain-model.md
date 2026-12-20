# Domain Model

This document is the normative domain reference and ubiquitous language glossary for Persica and its pure protocol core `carozo`. It defines the bounded contexts, domain vocabulary, aggregate lifecycles and invariants, security domain events, and wire-to-domain representation boundaries. [System Architecture](architecture.md) holds the overall system design, [Ports and Adapters](ports-and-adapters.md) holds the port contract rules and catalogue, and [Threat Model](threat-model.md) documents the trust boundaries and adversary controls.

The goal is conceptual precision without ceremony. A domain abstraction earns its place when it eliminates a concrete bug class or invariant violation.

## Bounded Contexts and Context Map

The server contains two bounded contexts where language and consistency models diverge, plus two supporting capabilities that borrow their vocabulary without needing translation layers.

| Context | Owns | Why it is separate |
| --- | --- | --- |
| Authorization | Registered and dynamic CIMD clients, external `TrustedIssuer` policies, grants, authorization codes, sender bindings (`cnf.jkt` or `cnf.x5t#S256`), delegation chains, `jti` replay digests, scopes, authorization details, narrowed audiences, token issuance, refresh families, revocation, and introspection. | Governs the OAuth 2.1, MCP, workload federation, and token lifecycle state machines and is the only context where tokens exist. |
| Identity | Principals, Argon2id credential verifiers, TOTP factors, hashed recovery codes, WebAuthn passkeys, pending ceremony challenges, authentication strength and RFC 9470 step-up requirements, interactive sessions, parked authorization requests, hashed PAR requests, and sign-in attempt windows. | Governs human authentication, multi-factor verification, step-up enforcement, pre-grant request parking, and lockout controls, which OAuth leaves to the issuer. |

Client registration is a supporting registry inside Authorization rather than a third context because its rules are uniqueness and immutability over the same vocabulary (`client_id`, `redirect_uri`, `scope`, `aud`). Key signing and publication are infrastructure capabilities rather than a domain context because the domain requires only two operations: sign bytes with a named key and publish the verification key set.

```mermaid
flowchart TB
    Wire["External Wire Input (HTTP, Form, JSON, CBOR, Cookies)"]
    Identity["Identity Context (Principal, MFA, Session, ParkedRequest, PAR, AttemptWindow)"]
    Authz["Authorization Context (Client, Grant, CodeBinding, Scope, Tokens)"]
    Adapters["Storage Adapters (Memory and PostgresStore)"]

    Wire -->|"linear parsing boundary"| Identity
    Wire -->|"linear parsing boundary"| Authz
    Identity -->|"Consent with AuthStrength (ACR, AMR)"| Authz
    Adapters -->|"durable reconstruction (ADR 0002)"| Identity
    Adapters -->|"durable reconstruction (ADR 0002)"| Authz
```

Two explicit boundaries protect the core domain model:

- **Wire-to-domain parsing boundary:** Linear byte, CBOR, and `COSE_Key` decoders validate untrusted input at entry without normalizing security-critical strings such as redirect URIs.
- **Durable reconstruction boundary ([ADR 0002](../adr/0002-split-driven-ports-for-least-authority-and-atomic-transitions.md)):** Storage adapters reconstruct persisted identifiers and digests through explicit `from_bytes` or `parse_stored` constructors while keeping minting constructors private to `Entropy`.

## Ubiquitous Domain Vocabulary

The codebase uses the domain terms below consistently; wire field names such as `username` appear only at the form-parsing boundary, and `user` is never a domain term. Each row lists up to three primary anchor types in `carozo`, leaving exhaustive type inventories to `carozo` rustdoc.

### Core Domain Terms

These foundational concepts define the single-tenant issuer boundary, interactive authorization flows, and error and audit channels.

| Term | Primary types (`carozo`) | Definition | Is not |
| --- | --- | --- | --- |
| Issuer | `Issuer` | Root `https` identifier of this deployment published in every discovery document and token. | A tenant identifier; one process serves one issuer. |
| Instance | `instance` table | One deployment unit combining one issuer, one store, and one configuration file. | A realm or row in a multi-tenant table. |
| Client | `Client`, `ClientId`, `ClientIdentifier` | Registered application, dynamically resolved CIMD client, or non-human workload requesting, exchanging, revoking, or introspecting tokens. | A relying party (OIDC-specific ID-token consumer). |
| Principal | `Principal`, `PrincipalId`, `CredentialVerifier` | Subject that an authorization concerns (`sub` in tokens), paired with optional OIDC profile claims and a bounded Argon2id verifier. | A user account; a principal can be non-human. |
| Session | `Session`, `SessionId`, `SessionHash` | Authenticated browser interaction at the issuer, stored strictly as a SHA-256 hash. | A grant; one session can approve several grants. |
| Parked request | `ParkedRequest`, `ParkedHandle`, `ParkedStep` | Short-lived authorization request awaiting sign-in or consent, carrying granted permissions and optional step-up assurance requirements. | A durable grant or an authenticated session. |
| Consent | `Consent`, `GrantedPermissions` | Approved binding of principal, `ClientIdentifier`, and non-empty `GrantedPermissions` (scopes, authorization details, or both) that creates a grant. | Raw browser form input. |
| Grant | `Grant`, `GrantId`, `CodeBinding` | Single authorization from a principal to a client, encompassing its PKCE-bound code, permissions, and rotating single-use refresh token family. | A session or an isolated token row. |
| Scope | `Scope` | Case-sensitive set of RFC 6749 permissions in byte order. The set can be empty with nonempty `AuthorizationDetails`. | A raw space-delimited string. |
| Audience | `Audience` | Parsed, normalized non-empty set of target resource URIs carried in token `aud` claims. | An unvalidated list of strings. |
| Redirect | `Redirect`, `RegisteredRedirects` | Validated redirect URI matched byte for byte against registered values, ignoring port only on native loopback redirects. | A prefix-matched URL string. |
| Audit event | `AuditEvent`, `AuditTrail`, `AuditRecord` | Closed security fact carrying domain identifiers and zero attacker strings, returned in `Decision<T>` and persisted in append-only keyset-queried records. | A free-text log line or diagnostic message. |
| Outcome and fault | `Outcome<T>`, `ProtocolError`, `Fault` | Two disjoint result channels separating expected protocol denials from unserializable infrastructure outages. | A unified catch-all error type. |
| Capability | `AuthorizeCaps`, `TokenCaps`, `AdminClientsCaps` | Narrow `Copy` authority context or driven port trait injected explicitly into a core driving port. | Ambient state, a global singleton, or a driver client. |

### Extension and Security Vocabulary

These specialized concepts cover multi-factor authentication, pushed requests, sender binding, workload federation, agentic authorization, and key lifecycle controls.

| Term | Primary types (`carozo`) | Definition | Is not |
| --- | --- | --- | --- |
| Authentication strength | `AuthStrength`, `Acr`, `AcrValues` | Closed pairing of assurance level (`urn:carozo:acr:1` or `2`) and RFC 8176 method set, paired with bounded RFC 9470 step-up preference parsing. | Free-form `acr` strings or empty `amr` arrays. |
| TOTP and recovery codes | `TotpFactor`, `TotpCode`, `RecoveryCodeHash` | Enrolled RFC 6238 secret with monotonic `last_used_step`, paired with single-use 80-bit recovery codes stored strictly as SHA-256 digests. | Unredacted secrets or reusable codes. |
| Passkey and challenge | `PasskeyCredential`, `PendingChallenge`, `WebAuthnPolicy` | Enrolled resident `ES256` or `Ed25519` passkey with monotonic `sign_count`, single-use ceremony challenges, and validated `https://` Relying Party policy. | Raw CBOR blobs or reusable nonces. |
| Attempt window and lockout | `Attempts`, `LockoutPolicy` | Fixed-window sign-in failure counter keyed by `PrincipalName` and evaluated before directory lookup under a validated threshold and cooldown. | A principal record or unvalidated integers. |
| Pushed authorization request | `ParRequestUri`, `ParHandleHash`, `PushedAuthorization` | Short-lived, single-use RFC 9126 authorization request bound to one client and persisted solely as a SHA-256 handle digest. | A reusable request handle or plaintext URI at rest. |
| DPoP binding and nonce | `JwkThumbprint`, `DpopNonce`, `ReplayJtiHash` | Canonical SHA-256 JWK thumbprint (`cnf.jkt`), stateless surface-separated HMAC-SHA256 `DPoP-Nonce`, and single-use `jti` replay digest. | A database-stored nonce or cross-surface proof. |
| Confirmation claim | `ConfirmationClaim` | Closed, mutually exclusive sender-constraint enum carrying either `DpopJkt` or `CertThumbprint` ([ADR 0010](../adr/0010-terminate-mtls-on-dedicated-listener-with-exclusive-binding-and-live-reload.md)). | Two optional fields enabling ambiguous dual binding. |
| Mutual TLS and SPIFFE | `PresentedClientCert`, `CertTrust`, `SpiffeId` | Verified TLS 1.3 leaf thumbprint and closed trust provenance separating general PKI CAs from per-domain `spiffe://` X.509-SVID bundles. | Raw X.509 DER or a boolean CA flag. |
| Trusted issuer and keys | `TrustedIssuer`, `ExternalKeySet`, `ExternalAlgorithm` | Registered external OIDC issuer policy and verify-only key algebra isolating external `RS256` and `PS256` from first-party signing ([ADR 0007](../adr/0007-enforce-witness-typed-jwt-verification-refresh-rotation-and-isolated-external-rsa.md)). | An interactive login provider or first-party signing key. |
| Verified token witness | `VerifiedAccessToken`, `VerifiedDpopProof`, `VerifiedIdJagAssertion` | Closed, unforgeable proof struct with private fields constructed exclusively by a full signature and claim verification pipeline. | A boolean flag or unverified JSON payload. |
| Client metadata URL | `ClientMetadataUrl`, `ClientOrigin` | Validated `https://` CIMD identifier distinct at compile time from registered `ClientId`, preventing dynamic URLs from entering admin registration ([ADR 0012](../adr/0012-isolate-cimd-id-jag-rar-and-atomic-step-up-for-agentic-clients.md)). | A registered `ClientId` or unvalidated redirect URL. |
| Rich authorization details | `AuthorizationDetails`, `AuthorizationDetail` | Bounded RFC 9396 JSON permission array validated against client type allowlists and audiences, rendered HTML-escaped, and downscoped with exact extension equality. | Unbounded JSON or free-form scope strings. |
| Delegation and ID-JAG | `DelegationPolicy`, `IdJagTarget`, `ActorChain` | Delegation-only RFC 8693 exchange policy, target Resource AS rules for Leg 1 ID-JAG issuance, and immutable nested `act` chains. | Impersonation that hides the acting workload. |
| Workload lifecycle and quotas | `ClientLifecycle`, `WorkloadGovernance`, `QuotaLimiter` | Operational `Active` or `Suspended` state, ephemeral `expires_at`, hard `max_token_lifetime`, and post-authentication per-client token issuance budgets. | A soft-delete flag or pre-auth IP rate limit. |
| Signing key ring | `KeyRing`, `KeyStatus`, `ActiveSigningKey` | Pure monotonic key-lifecycle tracker enforcing `Active -> VerifyOnly -> Retired` transitions and retention floors across classical and `ML-DSA` keys. | A transactional aggregate with competing writers. |
| Administrative token verifier | `AdminTokenHash` | Domain-typed SHA-256 digest for isolated `[admin]` Bearer authentication, compile-time distinct from `ClientSecretHash`. | A plaintext token or OAuth client secret hash. |

### Closed Authentication Strength Mapping

Per [ADR 0008](../adr/0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md) and [ADR 0012](../adr/0012-isolate-cimd-id-jag-rar-and-atomic-step-up-for-agentic-clients.md), every authenticated session, consent-step parked request, interactive grant, OpenID Connect ID token, and interactive `at+jwt` access token carries one closed `AuthStrength` combination:

| Authentication factor combination | `AuthStrength` constructor | `acr` claim | `amr` claim |
| --- | --- | --- | --- |
| Password only | `AuthStrength::password_only` | `urn:carozo:acr:1` | `["pwd"]` |
| Password and RFC 6238 TOTP code | `AuthStrength::password_and_totp` | `urn:carozo:acr:2` | `["pwd", "otp", "mfa"]` |
| Password and single-use recovery code | `AuthStrength::password_and_recovery_code` | `urn:carozo:acr:2` | `["pwd", "mfa"]` |
| User-verified resident WebAuthn passkey | `AuthStrength::passkey_user_verified` | `urn:carozo:acr:2` | `["pop", "user", "mfa"]` |
| Presence-only WebAuthn passkey | `AuthStrength::passkey_presence_only` | `urn:carozo:acr:1` | `["pop", "user"]` |

A verified passkey assertion proves possession of a key (`pop`) and reports user presence (`user`). It does not establish where the authenticator stores the key. Persica counts the signed user verification flag as an additional factor under [WebAuthn Level 2 section 6.2.3](https://www.w3.org/TR/webauthn-2/#sctn-authentication-factor-capability). These assurance levels are local to Persica.

The first-party token verifiers accept both claims together or neither. When present, the pair must match one row, with each method listed once in any order. The browser sample requires both claims.

## Aggregates, Lifecycles, and Invariants

An aggregate is a transactional consistency boundary. One port method executes one atomic transition on one aggregate, and the stated invariant holds when that transition commits.

| Aggregate | Context | Core invariant | Implemented transitions |
| --- | --- | --- | --- |
| `Grant` | Authorization | Codes redeem and refresh tokens rotate at most once; replay revokes the grant atomically. Bulk client or principal revocation clears active grants atomically, replay `jti` digests accept at most once, all tokens store as SHA-256 digests, and grant kind, subject, sender binding, actor chain, permissions, and assurance stay immutable. | `create`, `redeem`, `issue`, `issue_client_token`, `rotate`, `resolve`, `revoke`, `revoke_by_client`, `revoke_by_principal`, `consume_replay_jti` |
| `ParkedRequest`, `Session`, `PendingChallenge`, and `PushedAuthorization` | Identity | Parked handles, ceremony challenges, and PAR handles are single-use and persist only as hashes. `Sessions::admit` enforces `required_acr` atomically without creating a session when unmet, and session expiry advances monotonically. | `park`, `parked_sign_in_requirements`, `parked_consent`, `lookup`, `admit`, `consume`, `touch`, `destroy`, `destroy_by_principal`, `store_challenge`, `consume_challenge`, `store_par`, `consume_par` |
| `AttemptWindow` | Identity | Increment and lockout evaluation execute atomically before `PrincipalLookup` across password, TOTP, and passkey failures so concurrent guesses cannot bypass the cap; cooldown `locked_until` outlives the counting window when configured. | `attempt`, `clear` |
| `Client` | Authorization | Registered `ClientId` is unique and compile-time distinct from `ClientMetadataUrl`. `Client::build` enforces exact redirects, mutually exclusive auth methods, exclusive `TokenBindingPolicy`, bounded JWKS (`1` to `8` public keys), `DelegationPolicy`, and bounded `authorization_details_types`. | `find`, `resolve`, `register`, `put`, `update_client_jwks`, `set_status`, `delete`, bounded `list` |
| `TrustedIssuer` | Authorization | Both `TrustedIssuerId` and exact `https://` `ExternalIssuerUrl` are unique. `TrustedIssuer::build` enforces exclusive `JwksUri` or static keys, verify-only algorithm allowlists, authorized grants, linear subject matchers, and bounded `max_token_age`. | `find_by_issuer`, `find_by_id`, `register`, `put`, `delete`, bounded `list` |
| `Principal`, `CredentialVerifier`, `TotpFactor`, and `PasskeyCredential` | Identity | `PrincipalId` and `PrincipalName` are unique and verifiers stay within Argon2id bounds. `put` preserves enrolled factors and omitted passwords; TOTP steps and non-zero passkey `sign_count` values advance strictly monotonically; recovery codes consume once. | `resolve`, `find`, `verifier`, `register`, `put`, `delete`, bounded `list`, plus TOTP and passkey store methods |

### Aggregate State Lifecycles

For authorization-code grants, the `Grant` aggregate governs code redemption, rotating refresh families, and replay-triggered revocation through one atomic state machine:

```mermaid
stateDiagram-v2
    [*] --> Open : Grants.create (CodeHash and CodeBinding)
    Open --> Redeemed : Grants.redeem (single-use)
    Redeemed --> ActiveFamily : Grants.issue (PKCE S256 verified)
    Redeemed --> Revoked : Code replay triggers Grants.revoke
    ActiveFamily --> ActiveFamily : Grants.rotate (generation g to g + 1)
    ActiveFamily --> Revoked : Grants.revoke, code replay, or refresh replay
    Revoked --> [*]
```

The state transitions below match the implemented behavior across all aggregates in `crates/carozo/src/`:

| Aggregate | State transition | Triggering port method | Failure or terminal state |
| --- | --- | --- | --- |
| `ParkedRequest` | `Absent` -> `AwaitingSignIn` | `Sessions::park` (no live session) | Expires after `parked_request_lifetime_seconds` |
| `ParkedRequest` | `Absent` -> `AwaitingConsent { subject, auth }` | `Sessions::park` (resumed live session) | Expires after `parked_request_lifetime_seconds` |
| `ParkedRequest` | `AwaitingSignIn` -> `AwaitingConsent { subject, auth }` + `Session::Live` | `Sessions::admit` (rotates handle atomically after checking `required_acr`) | `Retrieved::InsufficientAcr` consumes handle with no session; `Retrieved::Unknown` if expired or used |
| `ParkedRequest` | `AwaitingConsent { subject, auth }` -> `Consumed` | `Sessions::consume` (consent `approve` or `deny`) | Second submit returns `Retrieved::Unknown` |
| `PendingChallenge` | `Absent` -> `Live` -> `Consumed` | `ChallengeStore::store_challenge`, then `consume_challenge` | `Creation::Duplicate` on collision; `None` if expired or consumed |
| `Grant` | `Absent` -> `Open` (with `CodeHash` + `CodeBinding`) | `Grants::create` | `Creation::Duplicate` on code hash or ID collision |
| `Grant` | `Open` -> `Redeemed` | `Grants::redeem` | Winner receives `Redemption::Open(Grant)`; loser receives `Redemption::Consumed(GrantId)` and revokes |
| `Grant` | `Redeemed` -> `ActiveFamily` | `Grants::issue` (after PKCE succeeds) | Records generation-0 refresh digest and initial access `jti` digest atomically |
| `Grant` | `ActiveFamily(g)` -> `ActiveFamily(g + 1)` | `Grants::rotate` | Single-use CAS; replay revokes the grant in the same transaction and returns `Rotation::Replayed(GrantId)` |
| `Grant` | `ActiveFamily` -> `Revoked` | `Grants::revoke`, `revoke_by_client`, or `revoke_by_principal` | Idempotent; subsequent `resolve` and `rotate` report inactive or unknown immediately |
| `Client` | `Active` <-> `Suspended` -> `Deleted` | `ClientAdmin::set_status` or `delete` (paired with `Grants::revoke_by_client`) | `Unknown` if absent; suspended, expired, and deleted clients fail closed everywhere |
| `TrustedIssuer` | `Absent` -> `Enabled` <-> `Disabled` -> `Deleted` | `TrustedIssuerAdmin::{register, put, delete}` | Duplicate or URL conflict fails closed; disabled issuers refuse all external assertions |
| `Principal` | `Absent` -> `Active` -> `Deleted` | `PrincipalAdmin::{register, put, delete}` (`delete` cascades factors, sessions, and grants) | Duplicate or name conflict fails closed; `Deletion::Unknown` if absent |
| `Session` | `Live` -> `Live (extended)` -> `Destroyed` | `Sessions::touch`, `destroy`, or `destroy_by_principal` | `Recognized::Unknown` if expired or destroyed; bulk destroy removes all principal sessions atomically |
| `AttemptWindow` | `Permitted` -> `Exhausted { until }` | `AttemptLimiter::attempt` (`max_attempts` in `window`, locked for `lockout_duration`) | `AttemptLimiter::clear` on sign-in success, admin unlock, or cooldown expiry |
| `TotpFactor` | `Absent` -> `Enrolled` -> `StepAdvanced(step)` -> `Deleted` | `TotpStore::{set_totp, consume_totp_step, delete_totp}` | `TotpStepOutcome::Replayed` on equal or older step; `delete_totp` removes factor and recovery codes atomically |
| `RecoveryCodeHash` | `Unused` -> `Consumed` | `TotpStore::has_recovery_code`, then `consume_recovery_code` after password match | `RecoveryCodeOutcome::Unknown` on replay or concurrent loss |
| `PasskeyCredential` | `Absent` -> `Enrolled` -> `SignCountUpdated(n)` -> `Deleted` | `PasskeyStore::{register_passkey, update_passkey_sign_count, delete_passkey}` | `Creation::Duplicate` on collision; `SignCountOutcome::Cloned` refuses non-increasing counters |

### Why Grant Is One Aggregate

Modeling authorization codes, refresh families, and issued tokens as separate stores splits one consistency boundary into multiple calls, creating a crash window between consuming a code and opening its grant and pushing transaction coordination into the adapter. Keeping `Grant` as one aggregate establishes the core design rule: **one port method per atomic state transition of one aggregate**, which eliminates transaction handles from port signatures and gives code replay explicit domain meaning (`Redemption::Consumed(GrantId)`).

### Structures That Are Not Aggregates

`SigningKey` is not an aggregate because key retirement is monotonic over time with no competing transactional writers. Server configuration is a startup value rather than a transactional aggregate.

## Domain Security Events

The core returns security facts as closed `AuditEvent` values inside `Decision<T>.audit` (`crates/carozo/src/audit/`). Every variant maps bijectively to its snake-case `AuditEventKind`, carries only resolved domain identifiers or closed enums, and **never** holds raw attacker-supplied strings, passwords, handles, or tokens.

| Driving port | Primary `AuditEvent` variants | Carried domain fields |
| --- | --- | --- |
| `discover` | `KeySetPublished` | `keys: Vec<KeyId>` |
| `par::push` and `authorize::begin` | `ParRequestPushed`, `ParRequestConsumed`, `ParRequestRefused`, `AuthorizationRequestReceived`, `ClientRefused`, `RedirectRefused`, `ScopeRefused`, `AuthorizationDetailsRefused`, `StepUpUnmet`, `SessionResumed` (plus CIMD, client auth, and DPoP events) | Resolved `ClientIdentifier`, `ClientMetadataUrl`, `CimdRejectionReason`, `Acr`, or `PrincipalId` (zero fields on refusal or DPoP denials) |
| `signin::submit` | `SigninSucceeded`, `SigninRefused`, `StepUpUnmet`, `TotpVerified`, `TotpRefused`, `TotpReplayed`, `RecoveryCodeUsed`, `AttemptLimited`, `CredentialCheckBusy`, `ParkedRequestUnknown`, `ParkedRequestWrongStep` | `PrincipalId`, `ClientIdentifier`, `Acr`, `RefusalReason`, `until`, `retry_after`, or `ParkedStep` |
| `authorize::decide` | `ConsentGranted`, `ConsentDenied`, `ClientMetadataResolved`, `ClientMetadataRejected`, `ParkedRequestUnknown`, `ParkedRequestWrongStep` | Resolved `ClientIdentifier`, `ClientMetadataUrl`, `CimdRejectionReason`, `PrincipalId`, or `ParkedStep` |
| `token::exchange` and `client_credentials` | `CodeRedeemed`, `CodeReplayed`, `ClientMismatch`, `RedirectMismatch`, `CodeExpired`, `VerifierMissing`, `VerifierMismatch`, `RefreshTokenRotated`, `RefreshTokenReplayed`, `RefreshTokenExpired`, `ScopeExceeded`, `GrantRevoked`, `TokenIssued`, `IdTokenIssued`, `ClientCredentialsIssued`, `ClientRateLimited` | Stored `GrantId`, `ClientIdentifier`, `RevocationReason`, plus shared client auth, CIMD, and DPoP denial fields |
| `token_exchange` and `jwt_bearer` | `TokenExchanged`, `IdJagIssued`, `IdJagExchanged`, `JwtBearerIssued`, `ExternalAssertionRejected`, `AuthorizationDetailsRefused`, `ClientExpiredRejected`, `ClientRateLimited` | `GrantId`, `ClientIdentifier`, `ExternalIssuerUrl`, optional `TrustedIssuerId`, bounded `actor_depth`, plus client auth and DPoP fields |
| `revoke::revoke` and `introspect::introspect` | `TokenRevoked`, `GrantRevoked`, `RevocationClientMismatch`, `TokenIntrospected` (plus client auth, mTLS, expiry, and CIMD events) | `GrantId`, `ClientIdentifier`, `TokenKind`, `RevocationReason`, or boolean `active` verdict |
| `userinfo` and `logout` | `UserinfoServed`, `UserinfoDenied`, `MtlsClientAuthFailed`, `DpopProofRejected`, `DpopProofReplayed`, `DpopNonceRequired`, `SessionEnded`, `LogoutRefused` | Authenticated `PrincipalId` and `ClientIdentifier` (zero fields on denial events) |
| `totp` and `webauthn` ceremonies | `TotpEnrolled`, `TotpRefused`, `PasskeyEnrolled`, `PasskeyVerified`, `PasskeyRefused`, `PasskeyCloned`, `StepUpUnmet`, `AttemptLimited`, `ParkedRequestUnknown`, `ParkedRequestWrongStep` | `PrincipalId`, `ClientIdentifier`, `Acr`, `until`, or `ParkedStep` (zero fields on `PasskeyRefused`) |
| `admin` entities (`clients`, `trusted_issuers`, `principals`) | `AdminClientRegistered`, `AdminClientUpdated`, `AdminClientJwksUpdated`, `ClientStatusChanged`, `AdminClientDeleted`, `TrustedIssuerRegistered`, `TrustedIssuerUpdated`, `TrustedIssuerDeleted`, `AdminPrincipalRegistered`, `AdminPrincipalUpdated`, `AdminPrincipalDeleted`, `TotpDeleted`, `PasskeyDeleted` | Registered `ClientId`, `ClientStatus`, `revoked_grants`, `TrustedIssuerId`, or `PrincipalId` |
| `admin` operations and server guards | `RateLimited`, `AdminAuthFailed`, `AdminLockoutCleared`, `AdminKeyStaged`, `AdminKeyPromoted`, `AdminKeyRetired`, `AdminTlsCertificateReloaded`, `AdminTokenVerifierReloaded`, `MtlsTrustBundlesReloaded` | Closed `RateLimitSurface` or `KeyId` (zero fields on auth, lockout, TLS, token, and mTLS reload events) |

Every `AuditEvent` variant maps bijectively to the closed `AuditEventKind` enum so audit query filters and Prometheus counters remain bounded. `SigninRefused` carries a closed `RefusalReason` enum, and `GrantRevoked` carries a closed `RevocationReason` enum (`code_replayed`, `refresh_token_replayed`, and `client_revocation`). The operator audit stream records the exact check that failed while the browser receives one uniform refusal page, preventing credential and account oracles.

## Wire-to-Domain Representation Boundary

Wire inputs deserve strict parsing, not parallel data-transfer hierarchies. **Introduce a distinct domain type only where meaning or invariants change.**

| Wire input | Domain type decision |
| --- | --- |
| `aud` (string or array) | `Audience` parsed, normalized set. Meaning changes from JSON syntax to an authorization set. |
| `redirect_uri` (text) | `Redirect` validated exclusively through `RegisteredRedirects::matches` (or `Redirect::parse_stored` for durable state). |
| `exp` / `iat` (whole seconds) | `Timestamp` in Unix milliseconds with one `NumericDate` conversion pair (`to_numeric_date` / `from_numeric_date`). |
| `scope` (space-delimited text) | `Scope` parsed set with canonical serialization. |
| `client_id` (validated text or HTTPS URL) | `ClientIdentifier` (`Registered(ClientId)` or `MetadataUrl(ClientMetadataUrl)`) validated once at protocol entry; administrative surfaces accept `ClientId` strictly. |
| `authorization_details` (JSON array) | `AuthorizationDetails` parsed with unique-key, byte, item, depth, and extension-key bounds and validated against client `authorization_details_types` and `audience`. |
| `acr_values` (space-delimited text) | `AcrValues` parsed linearly (`<= 8` visible-ASCII tokens, `<= 512` bytes) and resolved strictly against closed `Acr`. |

Three mandatory rules apply at this boundary: never normalize security-critical strings such as `redirect_uri` during conversion, keep the wire parsing module thin with no protocol decisions, and never create symmetric application-layer DTOs that only copy fields.

## Rejected Domain Modeling Patterns

Each pattern below is rejected because it increases complexity or weakens security invariants in this codebase.

| Pattern | Reason for rejection |
| --- | --- |
| Repository per aggregate or generic `Repository<T>` | Hides conditional writes and row locks, silently pushing invariants out of the core into adapters. |
| Separate domain services layer | Protocol driving ports already orchestrate cross-entity workflows; a second layer would only forward calls. |
| CQRS | Read and write shapes are identical small domain values; separating them adds synchronization overhead without benefit. |
| Event sourcing | An append-only audit stream emitted from `Decision.audit` provides operational auditability at a fraction of the complexity. |
| Specification objects | Two predicates are two functions; object wrappers add ceremony without reuse. |
| Unit of work | Each port method is the transaction boundary; a second abstraction competes with it. |
| Newtype around every string | A newtype earns its place only when two values sharing a representation must never be interchangeable. |

## Port Contract Implications

Keeping each aggregate transition atomic inside one port method, persisting trails through an append-only `AuditSink`, and isolating memory-hard password verification behind a bounded capability separates use-case orchestration from storage and cryptography adapters. [Ports and Adapters](ports-and-adapters.md) defines the interface rules, the driving capability contexts, and the complete driven port catalogue.
