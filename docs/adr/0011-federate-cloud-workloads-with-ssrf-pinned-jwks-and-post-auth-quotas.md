# 0011 Federate Cloud Workloads with SSRF-Pinned JWKS and Post-Auth Quotas

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `carozo`, `persica-server`

## Decision Context

Cloud workloads authenticate across trust boundaries using short-lived external OIDC tokens from Kubernetes, cloud IAM providers, and CI runners, then exchange tokens to delegate authority downstream. Verifying external JWTs requires fetching remote JWKS endpoints without opening server-side request forgery (SSRF) paths to link-local metadata services, while cross-protocol token replay, unbounded delegation chains, and unauthenticated quota exhaustion threaten multi-tenant availability.

## Chosen Decision

`carozo` introduces `ClientAuth::FederatedJwt`, which verifies external workload assertions against registered `TrustedIssuer` policies enforcing RFC 10070 section 4 split `aud` matching, a cross-protocol `typ` denylist, linear `SubjectMatchRule` matching with zero regular expressions, and an explicit `ExternalReplayPolicy` choosing between single-use `ReplayStore` enforcement and bounded stateless acceptance. RFC 8693 token exchange operates in delegation-only mode, preserving nested `act` chains of depth `1..=4` and issuing zero refresh tokens.

`persica-server` fetches external JWKS documents through `CachedExternalKeyDirectory` backed by SSRF-pinned `outbound_http`: each request performs one DNS lookup, rejects non-global IP addresses before dialing the pinned `SocketAddr` with the original hostname SNI, refuses HTTP redirects, enforces a 5-second timeout and 64 KiB body cap, coalesces concurrent refreshes via singleflight, and applies failure cooldowns. Per-`ClientId` `QuotaLimiter` checks run strictly after client authentication succeeds so unauthenticated traffic cannot exhaust another workload quota. Administrative revocation stays split across single-aggregate ports `ClientAdmin::set_status` and `Grants::revoke_by_client`.

## Considered Alternatives

- **Using `reqwest` with redirect following for JWKS fetches:** Delegating outbound HTTPS to a high-level client accelerates setup, but automatic redirects and re-resolved DNS names open DNS-rebinding SSRF vectors and expand the workspace dependency tree beyond the dependency budget.
- **Regular-expression subject matchers:** Supporting arbitrary regex patterns in `TrustedIssuer` simplifies complex subject filters, but regex engines violate the pure-core zero-`regex` budget and risk catastrophic backtracking on attacker-controlled `sub` claims.
- **Pre-authentication quota accounting by claimed `client_id`:** Counting quota buckets before verifying client credentials saves cryptographic work on bursts, but any unauthenticated caller can lock out a valid workload by submitting its `client_id`.
- **Single transactional disable-and-revoke port:** Combining client suspension and grant revocation into one port method simplifies one caller, but this combination violates single-aggregate port boundaries across `ClientAdmin` and `Grants`.

## Expected Consequences

Cloud workloads federate without static client secrets, delegation depth remains bounded and auditable, and outbound JWKS fetching resists DNS rebinding and internal-network probing. Operators running internal private-IP identity providers must configure explicit static JWKS or local trust policy rather than unpinned private-IP fetches, and administrative automation that disables a compromised client must invoke both `ClientAdmin::set_status` and `Grants::revoke_by_client`. Impersonation-mode token exchange and refresh-token issuance from RFC 8693 remain closed.
