# Sample Browser Client

[Sign in and verify an ID token](../../docs/tutorials/first-sign-in.md) with a password, then try a passkey. The [launcher](../../crates/xtask/src/browser.rs) starts Persica with fresh keys, adds the [demo account and client](demo.toml), and opens the application in a temporary Firefox profile.

## Local Registration

This example uses the `native` client type for local evaluation. That registration permits the HTTP loopback callback `http://127.0.0.1:5173/callback`. The client origin `http://127.0.0.1:5173` also matches the configured cross-origin policy. The issuer uses `https://localhost:8080` because WebAuthn needs a relying party domain. Keep the two hosts distinct.

For an application with a web server, [register a web client](../../docs/how-to/connect-a-web-app.md) with an HTTPS callback.

## What the Application Checks

The [page](index.html) loads [app.js](app.js) without a build step. Each request uses a fresh PKCE verifier with `S256`, `state`, and `nonce`. The application asks for `prompt=login` so that you can change authentication methods without clearing cookies.

- The application removes the query from the address bar and compares `state` and `iss` with the request in `sessionStorage`.
- It checks the issuer in discovery metadata and exchanges the code and verifier at the discovered token endpoint.
- It verifies the signature with Web Crypto and the published signing keys. It requires a nonempty subject and checks the issuer, audience, authorized party, nonce, expiration, and [authentication strength](../../docs/architecture/domain-model.md#closed-authentication-strength-mapping) before displaying claims.

Any script on the client origin can read the stored request. Use only test accounts.
