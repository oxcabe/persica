# 0009 Enforce PKCE PAR private_key_jwt and DPoP Sender Binding

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `carozo`, `persica-server`

## Decision Context

Legacy OAuth 2.0 deployments suffer from authorization-code interception, mix-up attacks, parameter-pollution ambiguities, open redirects, replayable client assertions, and stolen bearer tokens. OAuth 2.1, RFC 9126 (Pushed Authorization Requests), RFC 9207 (Authorization Server Issuer Identification), RFC 9449 (DPoP), and RFC 10070 tighten these controls, requiring explicit protocol defaults that refuse weaker compatibility fallbacks.

## Chosen Decision

`carozo` mandates PKCE with `code_challenge_method=S256` and constant-time challenge verification on every authorization-code flow, refusing omitted or `plain` methods. Redirect validation requires an exact string match against registered URIs, permitting dynamic loopback port matching strictly for `ClientType::Native`. Form parsers refuse duplicate or malformed `application/x-www-form-urlencoded` fields, authorization responses include RFC 9207 `iss`, token responses send both `Cache-Control: no-store` and `Pragma: no-cache`, and CORS responses echo only exact registered origins with `Vary: Origin` while declining unconfigured preflight handling.

Confidential clients authenticate through HTTP Basic SHA-256 secret verifiers or RFC 7523 `private_key_jwt` assertions verified with RFC 10070 issuer-only `aud` matching and atomic single-use `replay_jti` recording in `ReplayStore`. Clients submit RFC 9126 Pushed Authorization Requests (`POST /oauth2/par`) stored via single-use 256-bit `ParHandleHash` digests in `ParStore`. Sender-constrained RFC 9449 DPoP proofs verify into `VerifiedDpopProof` backed by stateless HMAC-SHA256 rotating `DPoP-Nonce` challenges, keeping authorization-server token proofs (`AS`) strictly separated from `/oauth2/userinfo` resource-server proofs (`RS`) that require `ath`.

## Considered Alternatives

- **Permitting optional PKCE or `plain` challenges:** Accepting legacy clients without `S256` lowers migration friction, but this exception weakens code-interception protection and contradicts OAuth 2.1 requirements.
- **Accepting endpoint URLs as `private_key_jwt` `aud`:** Allowing token, PAR, or revocation endpoint URLs in `aud` matches older RFC 7523 interpretations, but RFC 10070 mandates exact issuer-only `aud` to stop cross-endpoint assertion replay.
- **Stateful server-stored DPoP nonces:** Persisting every issued nonce in PostgreSQL requires a database write on unauthenticated challenge responses; stateless HMAC-SHA256 time-bucketed nonces bound to the server secret avoid write amplification while preserving rotation.
- **Wildcard CORS (`*`) on token endpoints:** Broad CORS headers simplify browser client testing, but wildcard origins expose token responses across untrusted web origins; exact registered origin echoing enforces explicit trust boundaries.

## Expected Consequences

Authorization-code interception, parameter smuggling, cross-endpoint assertion replay, and bearer-token theft are mitigated uniformly across all OAuth 2.1 endpoints, as recorded in [Specifications Reference](../reference/specifications.md). Clients must implement PKCE `S256`, exact registered redirect URIs, issuer-only `aud` for `private_key_jwt`, and `DPoP-Nonce` retry handling when DPoP is enabled. Legacy OAuth 2.0 implicit grants, resource-owner password credentials, `plain` PKCE, and duplicate form parameters remain permanently closed.
