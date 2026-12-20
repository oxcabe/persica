# Sample Browser Client

In this walkthrough, you run a minimal browser client against a local `persica` instance to complete an OpenID Connect PKCE `S256` login. You enroll a WebAuthn passkey, sign in with that passkey, and inspect the verified ID token signature and claims in the browser. This sample requires no build step, no framework, no bundler, and no external dependency.

## What the Sample Holds

The following table lists each file in this directory and its role:

| File | Contents |
| --- | --- |
| `index.html` | Strict CSP document, request form, passkey enrollment link, claim summary table, and output block |
| `app.js` | PKCE `S256`, `state`, and `nonce` generation, discovery fetch, token exchange, Web Crypto ID token verification, and `textContent` rendering |
| `README.md` | This walkthrough and verification guide |

## What the Sample Is Not

Review the following boundaries before reusing any code from this directory:

- This sample is not a client library. It targets local development flows against this identity server.
- This sample is not a production client. It is a development artifact for local inspection.
- This sample does not persist refresh tokens or call protected resource APIs with the access token.

## Server Configuration Values

The `config/passkey.example.toml` file configures `persica` with WebAuthn passkeys, OpenID Connect scopes, and CORS rules for this page. The following table lists the default settings that the browser page uses:

| Value | Setting |
| --- | --- |
| Issuer | `https://localhost:8080` |
| WebAuthn Relying Party identifier | `localhost` |
| WebAuthn allowed origin | `https://localhost:8080` |
| Client identifier | `sample-app` |
| Client type | `native` |
| Registered redirect URI | `http://127.0.0.1:5173/callback` |
| Client origin in `[cors]` | `http://127.0.0.1:5173` |
| Default requested scope | `openid example:read` |
| ID token lifetime | 300 seconds |
| Authorization code lifetime | 60 seconds |

Browsers reject bare IP literals such as `127.0.0.1` as a WebAuthn Relying Party identifier, while accepting `localhost`. Because `fixtures/tls/dev-certificate.pem` covers both `localhost` and `127.0.0.1`, `config/passkey.example.toml` sets `server.issuer` to `https://localhost:8080`.

Serve this page from `http://127.0.0.1:5173` and from no other origin. The `[cors]` table matches the `Origin` header strictly by scheme, host, and port, so any other host or port fails cross-origin `fetch` calls. Browsers treat `127.0.0.1` as a potentially trustworthy origin, so `crypto.subtle` and `crypto.getRandomValues` work over HTTP without a separate TLS certificate.

## Step 1: Start the Server

Run this command from the repository root and leave the server running:

```sh
cargo run -p persica-server --bin persica --locked -- serve --config config/passkey.example.toml
```

The server binds `127.0.0.1:8080` with TLS 1.3 and serves the issuer `https://localhost:8080`. See [Configuration Reference](../../docs/reference/configuration.md) and [Local Quickstart](../../docs/tutorials/local-quickstart.md) for the configuration schema, development credentials, and transport details.

## Step 2: Trust the Development Certificate

The server uses the committed development TLS certificate at `fixtures/tls/dev-certificate.pem`. Until you trust that certificate locally, the browser blocks redirects and `fetch` calls to `https://localhost:8080`.

On macOS, add the certificate to the user `login` keychain and mark it trusted for development:

```sh
security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db fixtures/tls/dev-certificate.pem
```

Both the development certificate and its private key are public repository fixtures. Trust this certificate only on a local development host, and remove the trust entry when you finish:

```sh
security remove-trusted-cert fixtures/tls/dev-certificate.pem
```

On Linux, copy `fixtures/tls/dev-certificate.pem` to `/usr/local/share/ca-certificates/` and run `update-ca-certificates`. In Firefox, import the file under **Settings**, **Privacy & Security**, **Certificates**, **View Certificates**, **Authorities**, and **Import**. Restart the browser after importing the certificate.

## Step 3: Serve the Browser Client

Run this static file server from the repository root on `http://127.0.0.1:5173` and leave it running:

```sh
python3 - examples/browser-client 5173 <<'PY'
import http.server
import sys

document_root = sys.argv[1]
port = int(sys.argv[2])


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=document_root, **kwargs)

    def do_GET(self):
        if self.path.split("?")[0] in ("/callback", "/callback/"):
            self.path = "/index.html"
        super().do_GET()


http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
PY
```

This server maps `/callback` and `/callback/` to `/index.html` because one page starts the authorization flow and handles the callback. A plain `python3 -m http.server` command answers `/callback` with HTTP `404`.

## Step 4: Enroll a WebAuthn Passkey

Enrolling a passkey requires an active server session cookie on `https://localhost:8080`. Complete these steps to sign in as `demo` and enroll a passkey:

1. Open `http://127.0.0.1:5173/` in a WebAuthn-capable browser.
2. Confirm that **Issuer URL** is `https://localhost:8080`, **Client identifier** is `sample-app`, and **Requested scope** is `openid example:read`.
3. Select **Start the flow**.
4. On the server sign-in page, sign in as `demo` with the development password `demo-password-for-development`.
5. Select **Approve** on the consent prompt. The browser returns to `http://127.0.0.1:5173/callback`, verifies the password-only ID token, and displays `urn:carozo:acr:1` and `["pwd"]`.
6. Select **Enroll a passkey** on the sample page, or open `https://localhost:8080/oauth2/webauthn/enroll` directly while the server session is active.
7. Complete the browser WebAuthn registration prompt to bind a resident `ES256` or `Ed25519` passkey to the `demo` account.

## Step 5: Complete Passkey Login and Verify Claims

Complete these steps to authenticate with the enrolled passkey and verify the ID token claims:

1. Clear cookies for `https://localhost:8080` or open a fresh session so that the server prompts for sign-in again, then open `http://127.0.0.1:5173/`.
2. Verify that **Issuer URL** is `https://localhost:8080` and **Requested scope** is `openid example:read`.
3. Select **Start the flow**. The page generates a fresh PKCE `S256` verifier, `state`, and `nonce`, saves those values in `sessionStorage`, and redirects to `https://localhost:8080/oauth2/authorize`.
4. On the server sign-in page, select **Sign in with a passkey** and complete the authenticator user-verification prompt.
5. Select **Approve** on the consent prompt. The server redirects to `http://127.0.0.1:5173/callback` with `code`, `state`, and `iss`.
6. Confirm the following fields in the **Verified ID Token Claims** section:
   - **Verification status** shows `Verified`.
   - **Subject (`sub`)** shows `demo`.
   - **Authentication Context Class Reference (`acr`)** shows `urn:carozo:acr:2`.
   - **Authentication Method References (`amr`)** shows `["pop", "user", "mfa"]`.
   - **Authentication strength** shows **Key possession with user verification (MFA) at urn:carozo:acr:2**.
   - **Authentication time (`auth_time`)** and **Nonce (`nonce`)** match the completed login and stored request nonce.

If the authenticator confirms only user presence, the page shows `urn:carozo:acr:1` and `["pop", "user"]`. In both cases, `pop` indicates key possession and `user` indicates presence. The claims do not identify how the authenticator protects the key.

If you authenticate with a password and TOTP instead of a passkey, then the verified claims show `acr` as `urn:carozo:acr:2` and `amr` as `["pwd", "otp", "mfa"]`.

## What the Page Verifies

The `app.js` script executes the following protocol and cryptographic checks in order:

1. Generates 32 random bytes each for the PKCE verifier, `state`, and OpenID Connect `nonce`, computes the `S256` challenge with `crypto.subtle.digest`, and stores the flow parameters in `sessionStorage`.
2. Removes callback query parameters from the address bar with `history.replaceState` before running validation.
3. Checks exact `state` equality (RFC 6749 section 10.12) and exact RFC 9207 `iss` equality before clearing `sessionStorage`.
4. Fetches OpenID Provider Metadata from `/.well-known/openid-configuration`, confirms that `discovery.issuer` matches the configured issuer, and validates HTTPS URLs for `token_endpoint` and `jwks_uri`.
5. Exchanges the authorization code and `code_verifier` with a form-encoded `POST` request and no custom headers so that the browser sends no CORS preflight.
6. Verifies that `id_token` is present in the token response and fetches the published signing key set from `jwks_uri`.
7. Parses the compact JWS into canonical base64url segments, rejects forbidden header parameters (`jwk`, `jku`, `x5u`, `x5c`, `crit`, and `b64`), rejects `typ: at+jwt`, and accepts only `ES256`, `Ed25519`, or `EdDSA`.
8. Matches the unique `kid` in the JWKS, checks key type and curve pinning, and verifies the cryptographic signature with `crypto.subtle.importKey` and `crypto.subtle.verify`.
9. Validates exact `iss`, `aud` (and `azp` for multi-audience tokens), `nonce`, and integer `exp` in the future. Checks that `acr` and `amr` match a [supported authentication strength](../../docs/architecture/domain-model.md#closed-authentication-strength-mapping) with no duplicate methods.
10. Renders all verified claims and diagnostics strictly with `textContent`, with zero `innerHTML` writes.

## Sample Limitations

This sample is a development artifact without a formal security review. Address each of the following constraints before adapting any code for production:

- The PKCE verifier, `state`, and `nonce` live in `sessionStorage`, which any script on the same origin can read.
- The Content Security Policy in `index.html` locks `connect-src` to `https://localhost:8080` and `https://127.0.0.1:8080` for local development.
- Some older browsers lack Web Crypto `Ed25519` support and fail closed if the server rotates its active signing key to `Ed25519`.
- Trusting `fixtures/tls/dev-certificate.pem` applies only to local development hosts and must be reversed after testing.
