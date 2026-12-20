# 0015 Serve Static UI Assets Conditional Passkeys and Anti-Phishing Consent

**Status:** accepted on 2026-12-19
**Supersedes:** 0008 (browser CSP nonce and WebAuthn asset delivery)
**Scope:** `carozo`, `persica-server`

## Decision Context

The end-user authentication and consent flow is the only browser-facing HTML surface in `persica`. Under [ADR 0008](0008-harden-browser-signin-argon2id-pool-mfa-and-escaping-boundaries.md), WebAuthn passkey ceremonies relied on per-response 128-bit `CspNonce` entropy and inline `<script nonce="...">` blocks, and `Page::PasskeySignIn` rebuilt a client-side consent form in JavaScript while omitting `form-action 'self'`. That split duplicated consent markup, prevented browsers from caching the static ceremony script, left standard pages without a baseline accessible design system or passkey autofill on `Page::SignIn`, and risked diverging from anti-phishing presentation for dynamic Client ID Metadata Document (CIMD) clients and structured RFC 9396 `authorization_details`.

## Chosen Decision

`persica-server` compiles two zero-dependency static assets into the binary and serves both from memory with `Cache-Control: public, max-age=300`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, zero CORS headers, `405` with `Allow: GET` for non-`GET` methods, exemption from public rate limiting, and `404` on `[mtls]`:

- **`GET /assets/persica.css`:** Always served (`200 OK`, `text/css; charset=utf-8`). Provides austere WCAG 2.2 AA light and dark (`prefers-color-scheme`) `--p-*` custom properties. Optional `[branding].override_css` (`/assets/override.css`) loads second so operators override `--p-*` tokens cleanly without `!important`.
- **`GET /assets/webauthn.js`:** Served only when `[webauthn]` is configured (`200 OK`, `text/javascript; charset=utf-8`; `404` on all methods when `[webauthn]` is absent). One small vanilla ES2020+ script eliminates all inline `<script>` tags, implements WebAuthn Conditional UI (`autocomplete="username webauthn"` with `AbortController` abort-and-await handoff) on `Page::SignIn`, handles explicit passkey sign-in and passkey enrollment, and updates DOM text exclusively through `textContent`.

Removing inline scripts eliminates `CspNonce` and `Entropy::csp_nonce` completely. Every HTML page emits `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and one of three static Content-Security-Policy (CSP) headers:

- **Standard zero-JS pages** (`Page::SignIn` when `[webauthn]` is absent, `Page::TotpEnroll`, `Page::SignedOut`, and `Page::Error`): `default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.
- **Redirecting zero-JS pages** (`Page::Consent` and `Page::LogoutConfirm`): `default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'`.
- **WebAuthn pages** (`Page::SignIn` when `[webauthn]` is configured, `Page::PasskeySignIn`, and `Page::PasskeyEnroll`): `default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.

Post-passkey consent moves onto a canonical `GET /oauth2/authorize/consent` route (`GET`-only with `405 Allow: GET`, empty query string required, rate-limited on the public listener, `404` on `[mtls]`, zero CORS). The handler reads `__Host-persica-session` and `__Host-persica-correlator` cookies so parked handles never appear in URLs or logs, invokes `carozo::inspect_consent` via narrow `ConsentInspectCaps` (using read-only `Sessions::lookup` and `Sessions::parked_consent`) to verify live session and principal ownership without consuming the parked handle, and renders canonical `Page::Consent`. `POST /oauth2/webauthn/authenticate/finish` retains its existing JSON fields and adds `"consent_url": "/oauth2/authorize/consent"`, enabling `Page::PasskeySignIn` to enforce `form-action 'self'`.

`Page::Consent` hardens anti-phishing review across every sign-in path. For `ClientIdentifier::MetadataUrl`, it displays a `Verified origin` badge, prominent `https://<authority>`, the full metadata URL in monospace, and a non-alarmist ASCII Punycode (`xn--` label) warning notice whenever any host label begins with `xn--`. For RFC 9396 `authorization_details`, it renders structured `<dl>` cards (`Type`, `Locations`, `Actions`, `Data types`, `Identifier`, `Privileges`, and deterministic sorted extensions) with all dynamic text HTML-escaped at the `persica-server` rendering boundary; empty `authorization_details` emits zero `<pre>` elements and empty RAR-only `scope` omits the scopes section cleanly, as mapped in [Threat Model](../architecture/threat-model.md).

## Considered Alternatives

- **Retaining per-response CSP nonces and inline WebAuthn `<script>` blocks:** Keeping inline scripts avoids exposing `/assets/webauthn.js`, but requires `Entropy::csp_nonce` plumbing on every WebAuthn page render and prevents browser caching of static script bytes across ceremonies.
- **Rendering a client-side consent form inside `Page::PasskeySignIn`:** Building consent markup in JavaScript saves one local `GET` navigation after passkey assertion, but duplicates consent presentation logic, drifts from CIMD and RAR anti-phishing controls, and forces `Page::PasskeySignIn` to drop `form-action 'self'`.
- **Passing the parked consent handle in a query parameter on `/oauth2/authorize/consent`:** A query parameter simplifies stateless routing, but leaks the parked handle into browser history, proxy logs, and referrer metadata; reading `__Host-persica-session` and `__Host-persica-correlator` cookies keeps handles off URLs completely.
- **Adopting a Node.js frontend bundler, CSS framework, or HTML template crate (`askama`, `maud`):** External frontend toolchains or template crates simplify authoring, but they expand the supply-chain surface and violate the dependency budget enforced by [ADR 0001](0001-enforce-pure-protocol-core-and-dependency-budget.md).

## Expected Consequences

Browser pages drop all inline scripts and per-response CSP nonces, serve static cacheable UI assets with zero external dependencies, enforce `Referrer-Policy: no-referrer` universally, support passkey Conditional UI autofill on `Page::SignIn`, and present uniform CIMD origin, Punycode, and structured RAR consent cards from one canonical `Page::Consent` view. Passkey sign-in performs one extra local `GET /oauth2/authorize/consent` round trip after `POST /oauth2/webauthn/authenticate/finish`, and every `Sessions` adapter must implement and pass conformance tests for read-only `Sessions::parked_consent`. Inline `<script>` blocks, per-response CSP nonces, client-side consent DOM builders, and external frontend build toolchains remain closed.
