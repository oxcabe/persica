# 0008 Harden Browser Sign-In Argon2id Pool MFA and Escaping Boundaries

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `carozo`, `persica-server`

## Decision Context

The browser sign-in and consent surface is the sole HTML interface exposed by `persica`. Unbounded Argon2id password checks can exhaust server memory and CPU under brute-force traffic, timing differences or distinct error messages leak valid principal identifiers, login CSRF can bind an attacker session to a victim authorization flow, and overly restrictive character filters in the protocol core break RFC 6749 scope compliance when escaping belongs in HTML rendering.

## Chosen Decision

`carozo` accepts Argon2id PHC verifiers strictly within closed memory, iteration, and parallelism bounds, while `persica-server` runs every Argon2id verification on a bounded blocking pool (`MAX_CONCURRENT_VERIFICATIONS = 4` permits, `VERIFICATION_PERMIT_TIMEOUT = 100 ms`, returning `VERIFICATION_RETRY_AFTER = 1 s` when saturated). Unknown principals execute a constant-time dummy Argon2id check, TOTP and recovery-code verification runs before acquiring an Argon2id permit, and every authentication failure returns one uniform `SigninOutcome::Refused` value while recording the specific failure reason strictly in `AuditTrail`. Successful authentication emits closed `Acr` (`urn:carozo:acr:1` and `urn:carozo:acr:2`) and `Amr` claims.

Browser sessions use `__Host-persica-session` cookies, and parked authorization requests bind to the browser via a double-submit `__Host-persica-correlator` cookie rotated at sign-in. WebAuthn passkey ceremonies execute on isolated HTML pages protected by a per-response Content-Security-Policy (CSP) script nonce, while consent pages omit the `form-action` CSP directive so browsers follow cross-origin and native `redirect_uri` responses after consent submission. Per-principal sign-in lockout cooldown (`AttemptLimiter`) stays separate from per-peer HTTP rate limiting. Finally, `carozo` preserves the full RFC 6749 section 3.3 scope alphabet and `persica-server` escapes all dynamic values at HTML rendering time, as detailed in [Threat Model](../architecture/threat-model.md).

## Considered Alternatives

- **Unbounded `spawn_blocking` for Argon2id:** Spawning one blocking task per request avoids `503` backpressure on bursts, but concurrent sign-in floods quickly exhaust server RAM and starve token issuance.
- **Checking password before TOTP:** Verifying Argon2id before TOTP consumes a scarce memory-hard permit even on malformed second factors; verifying TOTP first sheds invalid MFA retries cheaply while still emitting uniform refusal outcomes.
- **Stripping HTML punctuation (`<`, `>`, `"`, `&`) from scope tokens in `carozo`:** Restricting domain alphabets in the core prevents XSS locally, but this restriction violates RFC 6749 section 3.3 and conflates protocol parsing with HTML output encoding.
- **Enforcing `form-action 'self'` on consent pages:** Applying `form-action 'self'` tightens form targets, but modern browsers block `303` redirects from a form POST to external relying-party `redirect_uri` destinations under `form-action`.

## Expected Consequences

Password verification stays bounded in memory and CPU, principal enumeration and login CSRF are blocked across both password and passkey ceremonies, and RFC 6749 scope tokens remain fully interoperable without weakening XSS defenses. Bursts exceeding four concurrent Argon2id checks within 100 ms receive `503 Service Unavailable` with `Retry-After: 1`, and every new HTML template in `persica-server` must escape all rendered domain strings explicitly. Combining lockout accounting with IP rate limiting or returning detailed sign-in failure reasons to browsers remains closed.
