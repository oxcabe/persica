# 0012 Isolate CIMD ID-JAG RAR and Atomic Step-Up for Agentic Clients

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `carozo`, `persica-server`

## Decision Context

Agentic clients and Model Context Protocol (MCP) tools introduce dynamic URL-based client identities, cross-domain identity assertions, structured fine-grained authorization payloads, and sensitive actions requiring fresh multi-factor authentication. Mixing dynamically fetched client metadata into static client registration paths, accepting unbounded JSON in authorization details, or splitting step-up authentication checks across separate session transitions risks SSRF, client impersonation, parser exhaustion, and time-of-check to time-of-use downgrades.

## Chosen Decision

`carozo` splits `ClientIdentifier` into `Registered(ClientId)` and `MetadataUrl(ClientMetadataUrl)`, where metadata URLs require `https://`, a non-root path, and a maximum length of 512 bytes. Client ID Metadata Documents (CIMD) remain disabled by default (`cimd.enabled = false`) and resolve through an isolated `ClientMetadataResolver` port (`HttpClientMetadataResolver` over SSRF-pinned `outbound_http`) that accepts inline `jwks` only, refuses `client_secret`, and enforces a 30-second negative cache on failed fetches.

Identity Assertion Authorization Grants (ID-JAG) verify exclusively into `VerifiedIdJagAssertion` requiring `typ: "oauth-id-jag+jwt"`: Leg 1 RFC 8693 issuance returns `token_type: "N_A"` while preserving `act` delegation chains, and Transaction Tokens remain explicitly deferred. RFC 9396 Rich Authorization Requests (RAR) parse through a bounded, unique-key JSON decoder capped at 4,096 bytes, 8 items, and nesting depth 4, validated against per-client allowlisted `authorization_details_types` while permitting an empty `scope` when `authorization_details` is supplied. RFC 9470 step-up authentication enforces `required_acr` atomically inside `Sessions::admit`, requests dynamic WebAuthn `user_verification: "required"` during step-up ceremonies, and emits mandatory `auth_time`, `acr`, and `amr` claims on interactive `at+jwt` access tokens.

## Considered Alternatives

- **Treating CIMD URLs as ordinary `ClientId` strings:** Storing URL identifiers inside `ClientId` avoids splitting the enum, but every lookup site would then risk triggering outbound HTTPS requests or confusing registered secrets with unauthenticated metadata documents.
- **Accepting `jwks_uri` or `client_secret` inside CIMD documents:** Permitting remote `jwks_uri` chains doubles outbound SSRF hops, while permitting shared secrets inside public metadata documents breaks confidentiality by design.
- **Implementing Transaction Tokens alongside ID-JAG:** Shipping Transaction Tokens concurrently would bind `carozo` to an evolving draft wire format before downstream resource servers converge; deferring Transaction Tokens keeps the core surface focused and auditable.
- **Enforcing `required_acr` in HTTP handlers outside `Sessions::admit`:** Checking session ACR before a separate admission call creates a race window between concurrent session updates and authorization-code issuance.

## Expected Consequences

Agentic clients gain opt-in CIMD discovery, isolated ID-JAG federation, bounded RAR payloads, and race-free RFC 9470 step-up enforcement without exposing registered-client paths to SSRF or schema ambiguity. Deployments must enable `cimd.enabled = true` explicitly and list allowed `authorization_details_types` per client before accepting CIMD or RAR requests, and clients relying on Transaction Tokens must wait for a future superseding record. Allowing `client_secret` in CIMD or non-atomic step-up checks remains closed.
