# HTTP Endpoints and Runtime Bounds Reference

This reference specifies every HTTP endpoint, response payload, security header, cookie attribute, cross-origin rule, revocation latency contract, isolated administrative route, Prometheus metric family, and runtime resource bound implemented in `persica`. Client integrators and operators use this document to verify wire behavior over TLS 1.3 (preferring RFC 10024 hybrid `X25519MLKEM768` and `SecP384r1MLKEM1024` key exchange with classical fallback) with ALPN `h2`. Every route requires TLS 1.3 and HTTP/2; cleartext connections receive a TLS alert, HTTP/1.1 peers fail ALPN negotiation, and peers offering no ALPN are closed before sending a frame.

## Endpoint Route Summary

The fixed public router matches registered paths exactly and enforces shared routing, body, rate-limit, and tracing rules across every surface.

| Method | Route path | Possible responses |
| --- | --- | --- |
| `GET` | `/.well-known/oauth-authorization-server` | `200` JSON discovery metadata or `503` |
| `GET` | `/.well-known/openid-configuration` | `200` identical JSON discovery metadata or `503` |
| `GET` | `/oauth2/jwks` | `200` multi-key JWKS or `503` |
| `POST` | `/oauth2/par` | `201` `request_uri` JSON, `400`, `401`, `408`, `413`, `429`, or `503` |
| `GET` | `/oauth2/authorize` | `200` HTML form, `303` error redirect, `400`, `429`, or `503` |
| `POST` | `/oauth2/authorize` | `200` sign-in or consent page, `303` redirect, `400`, `408`, `413`, `429`, or `503` |
| `GET` | `/oauth2/authorize/consent` | `200` consent page, `400`, `404` on `[mtls]`, `405`, `429`, or `503` |
| `POST` | `/oauth2/token` | `200` JSON token response, `400`, `401`, `408`, `413`, `429`, or `503` |
| `POST` | `/oauth2/revoke` | `200` empty body, `400`, `401`, `408`, `413`, `429`, or `503` |
| `POST` | `/oauth2/introspect` | `200` active metadata or `{"active":false}`, `400`, `401`, `408`, `413`, `429`, or `503` |
| `GET` | `/oauth2/userinfo` | `200` JSON claims, `401`, `403`, `429`, or `503` |
| `POST` | `/oauth2/userinfo` | `200` JSON claims, `400`, `401`, `403`, `408`, `413`, `429`, or `503` |
| `GET` | `/oauth2/session/end` | `303` redirect, `200` HTML page, `400`, `429`, or `503` |
| `POST` | `/oauth2/session/end` | `303` redirect, `200` HTML page, `400`, `408`, `413`, `429`, or `503` |
| `GET` | `/oauth2/totp/enroll` | `200` enrollment HTML or JSON, `401`, `429`, or `503` |
| `POST` | `/oauth2/totp/enroll/begin` | `200` challenge and `otpauth://` URI, `400`, `401`, `403`, `408`, `413`, `429`, or `503` |
| `POST` | `/oauth2/totp/enroll/confirm` | `200` eight recovery codes, `400`, `401`, `403`, `408`, `413`, `429`, or `503` |
| `GET` | `/oauth2/webauthn/authenticate` | `200` passkey sign-in page, `400`, `404`, `429`, or `503` |
| `POST` | `/oauth2/webauthn/authenticate/options` | `200` JSON challenge options, `400`, `404`, `408`, `413`, `429`, or `503` |
| `POST` | `/oauth2/webauthn/authenticate/finish` | `200` consent metadata or redirect JSON, `400`, `401`, `404`, `408`, `413`, `429`, or `503` |
| `GET` | `/oauth2/webauthn/enroll` | `200` enrollment HTML or JSON, `401`, `404`, `429`, or `503` |
| `POST` | `/oauth2/webauthn/enroll/options` | `200` JSON creation options, `400`, `401`, `403`, `404`, `408`, `413`, `429`, or `503` |
| `POST` | `/oauth2/webauthn/enroll/finish` | `200` enrolled credential ID, `400`, `401`, `403`, `404`, `408`, `413`, `429`, or `503` |
| `GET` | `/assets/persica.css` | `200` base CSS stylesheet, `404` on `[mtls]`, or `405` |
| `GET` | `/assets/override.css` | `200` override CSS stylesheet, `404`, or `405` |
| `GET` | `/assets/webauthn.js` | `200` WebAuthn script, `404`, or `405` |
| `GET` | `/readyz` | `200` ready JSON or `503` unready JSON |
| `GET` | `/healthz` | `200` `{"status":"ok"}` |

Every listener enforces the following cross-route transport and request rules:

- **Unlisted paths and methods:** Unlisted paths (including `/admin/v1/*` and `/metrics` on the public listener) answer `404` with no body. Unlisted methods answer `405` with an `allow` header (for example, `PUT /oauth2/authorize` advertises `GET, POST`, and `GET /oauth2/token` advertises `POST`).
- **Rate limiting:** Non-cached public routes enforce per-peer-IP `[rate_limit]` protection (`429` with `Retry-After` when exceeded). `/healthz`, `/readyz`, `/oauth2/jwks`, `/.well-known/*`, `/assets/persica.css`, `/assets/override.css`, and `/assets/webauthn.js` stay exempt.
- **Request body caps:** Every `POST` endpoint enforces a 65,536-byte body limit (`413` with no body) and a 15-second body read deadline (`408` with no body followed by connection close).
- **Content-Type requirements:** OAuth form endpoints (`/oauth2/authorize`, `/oauth2/token`, `/oauth2/revoke`, `/oauth2/introspect`, and `/oauth2/session/end`) and `POST /oauth2/userinfo` with a body require `Content-Type: application/x-www-form-urlencoded`.
- **MFA media types:** TOTP enrollment `POST` routes accept `application/x-www-form-urlencoded` or `application/json`. WebAuthn `POST` routes require `application/json`, except `POST /oauth2/webauthn/enroll/options`, which reads no body.
- **Distributed tracing:** When `[telemetry]` is configured, public and administrative listeners parse valid single W3C `traceparent` headers (`00-<32-hex>-<16-hex>-<2-hex>`) and export non-secret server spans non-blockingly.

## Discovery Metadata Endpoints

Clients fetch authorization server metadata from either well-known path before interacting with the server. Both paths serve identical bytes rendered and cached once at startup.

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/.well-known/oauth-authorization-server
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/.well-known/openid-configuration
```

Both commands return HTTP `200` with `content-type: application/json` and this JSON body under [config/example.toml](../../config/example.toml):

```json
{"issuer":"https://127.0.0.1:8080","authorization_endpoint":"https://127.0.0.1:8080/oauth2/authorize","pushed_authorization_request_endpoint":"https://127.0.0.1:8080/oauth2/par","token_endpoint":"https://127.0.0.1:8080/oauth2/token","revocation_endpoint":"https://127.0.0.1:8080/oauth2/revoke","introspection_endpoint":"https://127.0.0.1:8080/oauth2/introspect","userinfo_endpoint":"https://127.0.0.1:8080/oauth2/userinfo","end_session_endpoint":"https://127.0.0.1:8080/oauth2/session/end","jwks_uri":"https://127.0.0.1:8080/oauth2/jwks","response_types_supported":["code"],"response_modes_supported":["query"],"grant_types_supported":["authorization_code","refresh_token","client_credentials","urn:ietf:params:oauth:grant-type:token-exchange","urn:ietf:params:oauth:grant-type:jwt-bearer"],"token_endpoint_auth_methods_supported":["none","client_secret_basic","private_key_jwt"],"token_endpoint_auth_signing_alg_values_supported":["ES256","Ed25519","ES384","ML-DSA-44","ML-DSA-65","ML-DSA-87"],"revocation_endpoint_auth_methods_supported":["none","client_secret_basic","private_key_jwt"],"revocation_endpoint_auth_signing_alg_values_supported":["ES256","Ed25519","ES384","ML-DSA-44","ML-DSA-65","ML-DSA-87"],"introspection_endpoint_auth_methods_supported":["client_secret_basic","private_key_jwt"],"introspection_endpoint_auth_signing_alg_values_supported":["ES256","Ed25519","ES384","ML-DSA-44","ML-DSA-65","ML-DSA-87"],"code_challenge_methods_supported":["S256"],"dpop_signing_alg_values_supported":["ES256","Ed25519","ES384","ML-DSA-44","ML-DSA-65","ML-DSA-87"],"scopes_supported":["email","example:read","openid","profile"],"claims_supported":["sub","name","preferred_username","email","email_verified","auth_time","nonce","acr","amr"],"acr_values_supported":["urn:carozo:acr:1","urn:carozo:acr:2"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["ES256"],"authorization_response_iss_parameter_supported":true,"require_pushed_authorization_requests":false}
```

Discovery metadata adapts automatically to optional deployment features and key reloads:

- **Issuer and paths:** The `issuer` member reproduces `server.issuer` byte for byte, and each endpoint URL appends its fixed path to that root issuer.
- **Mutual TLS aliases:** When `[mtls]` is configured, discovery sets `"tls_client_certificate_bound_access_tokens":true` and appends `"tls_client_auth"` and `"self_signed_tls_client_auth"` to `token_endpoint_auth_methods_supported`, `revocation_endpoint_auth_methods_supported`, and `introspection_endpoint_auth_methods_supported`.
- **Mutual TLS endpoints:** With `[mtls]` enabled, `mtls_endpoint_aliases` maps `mtls.public_url` to `pushed_authorization_request_endpoint`, `token_endpoint`, `revocation_endpoint`, `introspection_endpoint`, and `userinfo_endpoint` (excluding `authorization_endpoint` and `end_session_endpoint`).
- **CIMD advertisement:** When `[cimd].enabled = true` is configured, discovery publishes `"client_id_metadata_document_supported":true` and omits this field when disabled.
- **Rich authorization types:** When any client or `[cimd]` configures RFC 9396 `authorization_details_types`, discovery publishes the sorted, deduplicated union in `authorization_details_types_supported` and refreshes it atomically on admin client mutations.
- **Atomic key reloads:** When `SIGHUP` reloads `[keys]`, `persica` swaps `id_token_signing_alg_values_supported` and `/oauth2/jwks` together in one snapshot. Startup exits with status `1` if the key set cannot be published.

## Public Key Set Endpoint

Resource servers and clients read public verification keys from `/oauth2/jwks`.

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/oauth2/jwks
```

The route returns HTTP `200` with `content-type: application/json` and this cached JSON Web Key entry under [config/example.toml](../../config/example.toml):

```json
{"keys":[{"kty":"EC","crv":"P-256","x":"HH1esLMp-8NVFtsLzMloyRgY_WZgskdiJJKz4fx00E4","y":"jS7lzj34LsVp-23cPAWoL3BIqecEHfyoIWXJ3CXlepk","use":"sig","alg":"ES256","kid":"es256-fixture"}]}
```

Each JWK uses unpadded base64url encoding, includes `use` and `kid`, and omits all private key fields (`d` or `priv`):

- **EC (`P-256` and `P-384`):** `kty`, `crv`, `x`, and `y` (RFC 7517 and RFC 7518).
- **OKP (`Ed25519`):** `kty`, `crv`, and `x` (RFC 9864).
- **AKP (`ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`):** `kty: "AKP"`, `alg`, and `pub` (RFC 9964).

The server caches rendered bytes per publication. A PostgreSQL replica checks the current revisions before answering a JWKS or discovery request. If the primary is unavailable or the replica cannot load the current key ring, the request returns HTTP `503` with `Cache-Control: no-store`.

## Interactive Authorization Endpoint

The `/oauth2/authorize` endpoint handles browser-based authorization requests, principal sign-in, and consent approval. The HTTP adapter performs no protocol decision; `carozo` validates clients, redirects, PKCE challenges, credentials, attempt windows, and consent grants.

### Authorization Request Processing

Start an authorization code flow at `/oauth2/authorize` with `response_type=code` and PKCE `S256`. Use a `GET` query or send the parameters in a `POST` body with `Content-Type: application/x-www-form-urlencoded`. For a pushed request, send only `client_id` and `request_uri` by either method.

A POST request with a nonempty query returns `400`. Keep the local interaction fields `handle`, `username`, `password`, `totp`, and `decision` out of the initial form. A form that mixes client parameters and interaction fields returns `400` without a redirect.

Use a top-level GET navigation to resume a session from another site. Browsers omit the [`SameSite=Lax` session cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#lax) on cross-site form POST requests.

```sh
curl -sS -D - --http2 --cacert fixtures/tls/dev-certificate.pem \
  'https://127.0.0.1:8080/oauth2/authorize?response_type=code&client_id=sample-app&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&scope=example%3Aread&state=state-1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256'
```

The endpoint evaluates session state, scopes, resources, step-up authentication, and rich authorization details under the following rules:

- **Session detection:** Without a live `__Host-persica-session` cookie, the server renders the sign-in form and sets `__Host-persica-correlator`. A live session skips sign-in and renders consent; invalid or expired cookies fall back to sign-in.
- **Silent prompt handling:** Under `prompt=none`, missing sign-in redirects with `login_required`, missing consent redirects with `consent_required`, and unsupported account selection redirects with `account_selection_required`.
- **Scope matching.** Each token must match its registered spelling. For example, `OpenID` is a separate permission from `openid`. Only `openid` requests OpenID Connect.
- **Default scope resolution:** An omitted `scope` defaults to the client registered scope set when `authorization_details` is absent, or resolves to an empty `Scope` when valid RFC 9396 `authorization_details` is supplied (RFC 9396 section 3.1).
- **Resource narrowing:** Single or repeated RFC 8707 `resource` parameters narrow access token `aud` claims across `PushedAuthorization` and `ParkedRequest`. Unregistered, empty, relative, fragment, or userinfo values fail closed with `invalid_target`.
- **Dynamic CIMD clients:** When `[cimd].enabled = true`, `client_id` can carry an HTTPS `ClientMetadataUrl` resolved through `ClientMetadataResolver` under `[cimd]` ceilings. When disabled, URL-formatted `client_id` values answer `400` with zero outbound IO.
- **Rich authorization details:** Optional RFC 9396 `authorization_details` accepts a JSON array (`<= 4,096` bytes, `<= 8` objects, depth `<= 4`, `<= 8` extension keys per object, unique keys). Each object `type` must match client `authorization_details_types`, and each `locations` URI must belong to client `audience`.
- **Rich authorization refusals:** Malformed or disallowed `authorization_details` payloads redirect with `error=invalid_authorization_details` (or answer `400` at `/oauth2/par`) and emit `authorization_details_refused`.
- **Consent card rendering:** Consent pages render `authorization_details` as HTML-escaped `<dl>` cards (`Type`, `Locations`, `Actions`, `Data types`, `Identifier`, `Privileges`, sorted extensions) with zero `<pre>` elements when empty and omitted scopes when RAR-only.
- **CIMD origin display:** For dynamic `ClientIdentifier::MetadataUrl` clients, consent pages display a `Verified origin` badge, prominent `https://<authority>`, the full monospace metadata URL, and a non-alarmist ASCII Punycode notice when any label starts with `xn--`.
- **Step-up `acr_values`:** Optional RFC 9470 `acr_values` accepts up to `8` space-delimited visible-ASCII tokens (`<= 512` bytes) and selects the first supported value (`urn:carozo:acr:1` or `urn:carozo:acr:2`). Unsupported lists redirect with `error=unmet_authentication_requirements` and emit `step_up_unmet`.
- **Session freshness and enforcement:** Insufficient session `acr` or expired `max_age` forces fresh sign-in (or redirects under `prompt=none` with `unmet_authentication_requirements` or `login_required`). `Sessions::admit` enforces `required_acr` atomically, consuming the handle without creating a session, emitting `step_up_unmet`, and redirecting with `error=unmet_authentication_requirements`, `state`, and `iss` on failure.
- **Redirect URI matching:** Redirect URIs match registered values byte for byte, ignoring only the port component on loopback redirects for `native` clients per RFC 8252 section 8.4.

### Sign-In Form Submission

Principals authenticate by posting credentials to `POST /oauth2/authorize` with a double-submitted parked request handle:

```sh
curl -sS -D - --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'content-type: application/x-www-form-urlencoded' \
  -H 'cookie: __Host-persica-correlator=<handle>' \
  --data 'handle=<handle>&username=demo&password=<password>&totp=<optional-6-digit-or-recovery-code>' \
  https://127.0.0.1:8080/oauth2/authorize
```

Sign-in submission enforces credential parity, multi-factor verification, and pool backpressure under these rules:

- **Correlator and length guards:** Both the `handle` form field and matching `__Host-persica-correlator` cookie must be present before consuming an attempt. Passwords exceeding 512 bytes fail before acquiring an Argon2id permit.
- **Password and TOTP factors:** Principals without TOTP authenticate with password only (`urn:carozo:acr:1`, `["pwd"]`). TOTP-enrolled principals submit a 6-digit RFC 6238 code (`urn:carozo:acr:2`, `["pwd", "otp", "mfa"]`) or one single-use recovery code (`urn:carozo:acr:2`, `["pwd", "mfa"]`).
- **TOTP verification order:** The server validates `totp` syntax before acquiring an Argon2id permit and commits `last_used_step` or consumes the recovery code only after password verification succeeds.
- **Progressive passkey UI:** When `[webauthn]` is configured, `Page::SignIn` sets `autocomplete="username webauthn"` and renders a hidden `#passkey-section` revealed by `/assets/webauthn.js` (with Conditional UI and `AbortController` abort-and-await handoff). Password and TOTP sign-in keep working without JavaScript, and the standalone `GET /oauth2/webauthn/authenticate?handle=<handle>` ceremony page remains available.
- **Success and failure responses:** Valid credentials answer `200` with the consent prompt, rotate `__Host-persica-correlator`, and set `__Host-persica-session`. Rejected credentials answer `400` with one uniform error page without disclosing which factor failed.
- **Lockout policy:** Reaching `lockout.max_attempts` failures within `lockout.window_seconds` (5 failures in 60 seconds by default) engages a `lockout.lockout_seconds` cooldown (300 seconds by default) returning `429` with `Retry-After`.
- **Argon2id pool cap:** Credential verification runs on a dedicated 4-permit blocking pool costing 11.557 ms and 19.14 MiB at the floor. Waiting more than 100 ms for a permit answers `429` with `Retry-After: 1`.

### Consent Decision Submission

Authenticated browsers inspect consent at `GET /oauth2/authorize/consent` (after passkey sign-in) and submit `approve` or `deny` decisions to `POST /oauth2/authorize`:

```sh
curl -sS -D - --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'content-type: application/x-www-form-urlencoded' \
  -H 'cookie: __Host-persica-correlator=<handle>; __Host-persica-session=<session>' \
  --data 'handle=<handle>&decision=approve' \
  https://127.0.0.1:8080/oauth2/authorize
```

Consent display and submission enforce the following route and replay guarantees:

- **Canonical consent route:** `GET /oauth2/authorize/consent` accepts `GET` only (`405` with `Allow: GET` otherwise), requires an empty query string (`400` otherwise), enforces public `[rate_limit]`, answers `404` on `[mtls]`, and emits zero CORS headers.
- **Cookie-bound inspection:** `GET /oauth2/authorize/consent` reads `__Host-persica-session` and `__Host-persica-correlator` (keeping parked handles out of URLs and logs) and invokes read-only `carozo::inspect_consent` (`ConsentInspectCaps` calling `Sessions::lookup` and `Sessions::parked_consent`) to render `Page::Consent`.
- **Decision submission:** The consent form posts `handle` and `decision` (`approve` or `deny`) to `POST /oauth2/authorize` while double-submitting the rotated handle in `__Host-persica-correlator`.
- **Form disambiguation:** Presence of `username` or `password` selects sign-in, presence of `decision` selects consent, and bodies containing both or neither answer `400` with the error page.
- **Single-use consumption:** Either consent decision consumes the parked request once, so replaying the same handle returns `400` with the error page.

### Authorization Redirect Responses

Consent decisions return HTTP `303` with a `Location` header (never `307`, which could cause a browser to replay the `POST` body). The redirect builder appends form-encoded parameters to the registered redirect URI, preserving any existing query string on that URI.

| Outcome | Location header format |
| --- | --- |
| Approval | `<registered redirect>?code=<code>&state=<state>&iss=<issuer>` |
| Denial | `<registered redirect>?error=access_denied&state=<state>&iss=<issuer>` |

The `state` parameter appears whenever the authorization request supplied one (RFC 6749 section 4.1.2). The `iss` parameter appears in both granted and denied redirects (RFC 9207 section 2).

### Compiled HTML Pages, Branding, and Security Headers

The `persica` binary embeds all interactive HTML views and static assets in memory with linear HTML escaping and strict static Content Security Policy headers.

- **Embedded HTML views:** Zero-JavaScript views include `Page::SignIn` (when `[webauthn]` is absent), `Page::Consent`, `Page::Error`, `Page::LogoutConfirm`, `Page::SignedOut`, and `Page::TotpEnroll`. WebAuthn views include `Page::SignIn` (when `[webauthn]` is configured), `Page::PasskeySignIn`, and `Page::PasskeyEnroll`.
- **Output escaping:** No raw request bytes reach a rendered page. `Page::render` HTML-escapes `&`, `<`, `>`, `"`, and `'` with a linear byte scanner while preserving the full RFC 6749 scope alphabet and `[branding].title`.
- **Base and override stylesheets:** Every HTML page links `/assets/persica.css` first (`text/css; charset=utf-8`, WCAG 2.2 AA light and dark `prefers-color-scheme` `--p-*` custom properties). When `[branding].override_css` is configured, pages link `/assets/override.css` second inside `<head>` so overrides apply without `!important` (`404` when absent).
- **WebAuthn script asset:** When `[webauthn]` is configured, WebAuthn pages load `/assets/webauthn.js` (`text/javascript; charset=utf-8`; `404` when absent). This ES2020+ script handles Conditional UI (`autocomplete="username webauthn"` with `AbortController`), explicit passkey sign-in, and enrollment using `textContent` exclusively with zero inline `<script>` tags.
- **Static asset headers and routing:** All enabled assets (`/assets/persica.css`, `/assets/override.css`, and `/assets/webauthn.js`) send `Cache-Control: public, max-age=300`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and zero CORS headers. They answer `405` with `Allow: GET` for non-`GET`, stay exempt from `[rate_limit]`, and answer `404` on `[mtls]`.
- **HTML response headers:** Every HTML page sets `Content-Type: text/html; charset=utf-8`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and one of three static `Content-Security-Policy` headers with zero inline scripts and zero per-response CSP nonces:

| Page group | `Content-Security-Policy` |
| --- | --- |
| Standard zero-JS pages (`Page::SignIn` when `[webauthn]` is absent, `Page::TotpEnroll`, `Page::SignedOut`, and `Page::Error`) | `default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` |
| Redirecting zero-JS pages (`Page::Consent` and `Page::LogoutConfirm`) | `default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'` (omits `form-action` because `303` redirects target registered client origins) |
| WebAuthn pages (`Page::SignIn` when `[webauthn]` is configured, `Page::PasskeySignIn`, and `Page::PasskeyEnroll`) | `default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` |

### Authorization Cookie Attributes and Limits

All browser cookies carry server-minted opaque values and use the `__Host-` prefix, requiring `Secure`, `Path=/`, and no `Domain` attribute.

| Cookie name | Value purpose | Attributes |
| --- | --- | --- |
| `__Host-persica-correlator` | Parked request handle double-submitted by sign-in, passkey options, and consent forms | `Secure; HttpOnly; SameSite=Lax; Path=/` |
| `__Host-persica-session` | Authenticated interactive session identifier | `Secure; HttpOnly; SameSite=Lax; Path=/` |
| `__Host-persica-logout` | Stateless CSRF token double-submitted by the logout confirmation form | `Secure; HttpOnly; SameSite=Lax; Path=/` |
| `__Host-persica-csrf` | Stateless CSRF token double-submitted by TOTP and WebAuthn enrollment routes | `Secure; HttpOnly; SameSite=Lax; Path=/` |

No active cookie sets `Max-Age`, so browsers discard session cookies when the browsing session ends. Completed logouts at `/oauth2/session/end` clear `__Host-persica-session` with `Max-Age=0`.

The `Cookie` header parser uses a bounded linear scan with hard limits: 4,096 bytes per header, 16,384 bytes across all `Cookie` headers combined, 64 cookies per request, 64 bytes per cookie name, and 256 bytes per cookie value. Over-bound headers and duplicate targeted cookie names are refused, while unrelated cookies exceeding per-entry name or value bounds are skipped.

### Authorization Refusal Matrix

Per RFC 6749 section 4.1.2.1, the endpoint never redirects when client or redirect URI validation fails, and redirects errors only after both validate.

| Condition | Response behavior |
| --- | --- |
| Client identifier or redirect URI fails validation | `400` with error page and no `Location` header |
| Response type, PKCE challenge, state, or scope fails after client and redirect validation | `303` with `Location` carrying `error`, `state` (when valid and present), and `iss` |
| `POST /oauth2/authorize` omits or mismatches `Content-Type: application/x-www-form-urlencoded` | `400` with error page and no `Location` header |
| Principal credential is rejected | `400` with error page naming `access_denied` |
| Sign-in attempt window is exhausted (configurable via `[lockout]`, default 5 failures in 60s with 300s lockout) | `429` with error page naming `temporarily_unavailable` and `Retry-After` |
| Credential check cannot acquire a blocking pool permit within 100 ms | `429` with error page naming `temporarily_unavailable` and `Retry-After: 1` |
| Consent decision denies the request or carries a registered destination refusal | `303` with `Location` carrying `error`, `state` (when present), and `iss` |
| Request body exceeds 65,536 bytes | `413` with no body |
| Request body misses the 15-second deadline | `408` with no body and connection close |
| Underlying capability is unreachable | `503` with no body |

## Pushed Authorization Request Endpoint

Clients push authorization request parameters directly over TLS 1.3 and HTTP/2 to `POST /oauth2/par` on `[server]` or `[mtls]` per RFC 9126 and RFC 10070 section 5.

- **Client authentication:** Authenticates callers using the same methods as `/oauth2/token` (`private_key_jwt` with strict issuer-only `aud`, HTTP Basic, `tls_client_auth`, `self_signed_tls_client_auth`, or public `client_id`, including opt-in CIMD URLs).
- **Parameter validation:** Accepts RFC 8707 `resource` (`400 invalid_target`), RFC 9470 `acr_values` (`400 unmet_authentication_requirements`), and RFC 9396 `authorization_details` (`400 invalid_authorization_details`), and rejects nested `request_uri` or `request` parameters.
- **DPoP binding:** Accepts `dpop_jkt` form parameters and `DPoP` HTTP headers per RFC 9449 section 10.1, returning `400 invalid_dpop_proof` on mismatch or `400 use_dpop_nonce` with `DPoP-Nonce` when a fresh nonce is required.
- **Handle storage and response:** Stores only a domain-separated SHA-256 `ParHandleHash` in `ParStore` and answers `201 Created` with `{"request_uri":"urn:ietf:params:oauth:request_uri:<43-char-handle>","expires_in":60}`.
- **Response headers:** Emits `Content-Type: application/json`, `Cache-Control: no-cache, no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, optional proactive `DPoP-Nonce`, and zero CORS headers.
- **Redemption at authorize.** Both [authorization request methods](#authorization-request-processing) consume the same single-use handle for the bound client. Extra parameters and expired handles return `400` without a `Location` header.

## Token Exchange, Workload Federation, and Refresh Endpoint

Clients obtain, exchange, or rotate tokens at `POST /oauth2/token` (on `[server]` or `[mtls]`) across five closed grant types: `authorization_code`, `refresh_token`, `client_credentials`, RFC 8693 `urn:ietf:params:oauth:grant-type:token-exchange`, and RFC 7523 section 2.1 `urn:ietf:params:oauth:grant-type:jwt-bearer`.

```sh
curl -sS -D - --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data 'grant_type=authorization_code&code=<code>&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&client_id=sample-app&code_verifier=<verifier>' \
  https://127.0.0.1:8080/oauth2/token
```

Client authentication, quotas, sender binding, and grant execution follow these rules:

- **Client authentication:** Public clients send `client_id`. Secretless workloads use `federated_jwt` bindings against registered `TrustedIssuer` policies. Confidential clients use `private_key_jwt` (issuer-only `aud`, per-JWK `nbf` or `exp`), HTTP `Authorization: Basic`, RFC 8705 `tls_client_auth` (including SPIFFE URI SANs), or `self_signed_tls_client_auth`.
- **Auth rejections and quotas:** Sending `client_secret` in the form body or mixing auth methods returns `invalid_client`. Suspended or expired clients fail closed; exceeding `tokens_per_minute` returns `429 Too Many Requests` with `Retry-After` and records `client_rate_limited`.
- **Resource narrowing:** Single or repeated RFC 8707 `resource` parameters narrow `at+jwt` `aud` claims across all five grants. Unregistered, empty, relative, fragment, or userinfo values fail closed with `400 invalid_target`.
- **Sender-constraining exclusivity:** Mutual TLS binding (`cnf.x5t#S256`) and DPoP binding (`cnf.jkt`) are mutually exclusive. Clients with `tls_client_certificate_bound_access_tokens = true` must connect to `[mtls]` with the matching certificate on issuance and refresh.
- **DPoP proof checks:** When a client sends a `DPoP` header, requires `dpop_bound_access_tokens`, or redeems a DPoP-bound code or public refresh token, the server verifies `VerifiedDpopProof` before touching grants.
- **DPoP nonces and binding:** Missing or stale nonces under `dpop.require_nonce = true` answer `400` with `{"error":"use_dpop_nonce"}` and `DPoP-Nonce` without burning codes or refresh tokens. Valid requests return `"token_type":"DPoP"`, `cnf.jkt`, and a proactive `DPoP-Nonce` header.
- **Client credentials grant:** `client_credentials` grants never issue refresh tokens or ID tokens, refuse `openid` scope, and store a tracked `GrantKind::ClientCredentials` row so `/oauth2/introspect` and `/oauth2/revoke` apply immediately.
- **RFC 8693 `token-exchange` delegation:** Requires `subject_token`, `subject_token_type` (`access_token`, `id_token`, or `jwt`), and a `delegation_policy` (optional `actor_token`, `actor_token_type`, `requested_token_type`, `resource`, `audience`, `scope`, `authorization_details`).
  - For `requested_token_type=urn:ietf:params:oauth:token-type:access_token` (or omitted), preserves `sub`, appends a nested `act` chain (`max_actor_depth` `1` to `4`), and verifies local tokens via `Grants::resolve`.
  - Intersects scopes without `openid`, downscopes `authorization_details` with exact `extensions` equality, clamps lifetime to `min(now + max_ttl, subject_token.exp, actor_token.exp)`, sets `issued_token_type` to `urn:ietf:params:oauth:token-type:access_token`, and never issues refresh or impersonated tokens.
- **RFC 8693 Leg 1 ID-JAG:** For `requested_token_type=urn:ietf:params:oauth:token-type:id-jag`, matches `audience` and `resource` against `delegation_policy.id_jag_targets`, maps `client_id` to `target_client_id`, and clamps lifetime to `min(now + target.max_lifetime, input exp)`. Signs `typ: "oauth-id-jag+jwt"` with fresh `jti` and optional `act`, emits `id_jag_issued`, and returns `"token_type":"N_A"` with `"issued_token_type":"urn:ietf:params:oauth:token-type:id-jag"`.
- **RFC 7523 section 2.1 `jwt-bearer`:** Requires `assertion` (plus `client_id` for `federated_jwt` or confidential auth). Generic external assertions verify against an enabled `TrustedIssuer` (static or SSRF-pinned remote JWKS across `ES256`, `ES384`, `Ed25519`, `ML-DSA`, and verify-only `RS256` and `PS256`).
  - Enforces RFC 10070 Case A `aud`, rejects cross-protocol `typ` headers (`at+jwt`, `dpop+jwt`, `client-authentication+jwt`, `secevent+jwt`, `oauth-id-jag+jwt`), evaluates linear `subject_rules`, enforces `ExternalReplayPolicy`, refuses `openid`, and issues a tracked non-refreshable `at+jwt`.
- **RFC 7523 Leg 2 ID-JAG:** Assertions with `typ: "oauth-id-jag+jwt"` route through `VerifiedIdJagAssertion`, requiring `"id_jag"` in `TrustedIssuer.allowed_grants`, sole single-string `aud == server.issuer`, exact `client_id` match with the caller, `resource` narrowing, mandatory single-use `jti` consumption, optional `act` preservation, and `id_jag_exchanged` emission.

A successful exchange or refresh returns HTTP `200` with `content-type: application/json` and these JSON members:

| Member | Meaning |
| --- | --- |
| `access_token` | Compact JWS serialization of the signed `ES256`, `Ed25519`, `ES384`, or `ML-DSA` access token (`typ: "at+jwt"`, carrying a fresh 128-bit `jti`, interactive `auth_time`, `acr`, and `amr` on `authorization_code` grants, optional `authorization_details`, optional exclusive `cnf.jkt` or `cnf.x5t#S256`, and optional nested `act` chain), or a signed `typ: "oauth-id-jag+jwt"` assertion for Leg 1 ID-JAG issuance. |
| `token_type` | `"Bearer"` for unbound or mTLS certificate-bound access tokens, `"DPoP"` for RFC 9449 sender-bound access tokens, or `"N_A"` for non-access security tokens such as Leg 1 ID-JAG assertions. |
| `expires_in` | Access token or ID-JAG lifetime in seconds bounded by deployment policy, client overrides, `max_token_lifetime_seconds`, `id_jag_targets.max_lifetime_seconds`, and input token remaining lifetime. |
| `issued_token_type` | `"urn:ietf:params:oauth:token-type:access_token"` or `"urn:ietf:params:oauth:token-type:id-jag"` on RFC 8693 `token-exchange` responses; omitted on other grant types. |
| `scope` | Granted space-delimited scope string (or narrowed scope on refresh, `token-exchange`, or `jwt-bearer`), omitted when empty alongside `authorization_details` per RFC 9396 section 3.1. |
| `authorization_details` | Granted RFC 9396 structured authorization details array (or downscoped subset on refresh or exchange); omitted when absent. |
| `refresh_token` | Rotating 256-bit opaque refresh token (43 unpadded base64url characters), omitted for `client_credentials`, `token-exchange`, and `jwt-bearer` grants or when `clients.issue_refresh_tokens = false`. |
| `id_token` | Signed OpenID Connect identifier token (`typ: "JWT"`) containing `iss`, `sub`, `aud`, `iat`, `exp`, `auth_time`, closed `acr` and `amr`, `at_hash`, and `nonce` (on initial authorization-code exchange only). Present only when the effective scope includes `openid`. |

Every token response, including `400` and `401` denials, sets both cache directives required by RFC 6749 section 5.1:

| Header | Value |
| --- | --- |
| `Cache-Control` | `no-store` |
| `Pragma` | `no-cache` |

Token denials and refresh rotation enforce the following invariants:

- **Error responses:** Denials answer `400` (or `401` with `WWW-Authenticate: Basic realm="persica"` when an HTTP `Authorization` header fails `invalid_client`) with `{"error":"<code>"}` (including `invalid_authorization_details`) and omit `error_description`.
- **Single-use refresh rotation:** Refresh rotation enforces strict compare-and-swap with zero grace period and an absolute family ceiling (`grant.issued_at + policy.refresh_token_lifetime_seconds`).
- **Replay revocation:** Presenting an already-rotated refresh token or already-redeemed authorization code revokes the entire owning grant atomically and returns `400` with `{"error":"invalid_grant"}`.
- **Scope narrowing errors:** Requesting a refresh scope outside the consented grant returns `400` with `{"error":"invalid_scope"}` without rotating the token.

## Token Revocation Endpoint

Public and confidential clients revoke a refresh token or a signed access token at `POST /oauth2/revoke` per RFC 7009:

```sh
curl -sS -D - --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data 'client_id=sample-app&token=<refresh_or_access_token>' \
  https://127.0.0.1:8080/oauth2/revoke
```

Revocation requests follow these processing and response rules:

- **Grant-wide revocation:** Revoking either a refresh token or an access token revokes the entire owning grant immediately.
- **Hint handling:** Unrecognized `token_type_hint` values are ignored, and the server searches across both refresh and access tokens regardless of hint.
- **Uniform success:** Valid, unknown, expired, already-revoked, and cross-client tokens all answer `200` with an empty body, `Cache-Control: no-store`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`.
- **Cross-client isolation:** Submitting a token owned by another client never mutates that grant and records `revocation_client_mismatch`.
- **Validation and auth errors:** Missing `token` answers `400 invalid_request`. Failed client authentication answers `401 invalid_client` with `WWW-Authenticate: Basic realm="persica"` when an `Authorization` header is present, or `400 invalid_client` otherwise.

## Token Introspection Endpoint

Authenticated confidential clients and protected resources inspect active token state at `POST /oauth2/introspect` per RFC 7662:

```sh
curl -sS -D - --http2 --cacert fixtures/tls/dev-certificate.pem \
  -u 'sample-confidential:sample-confidential-secret-for-development' \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data 'token=<access_or_refresh_token>' \
  https://127.0.0.1:8080/oauth2/introspect
```

Introspection authentication, visibility, and headers follow these rules:

- **Caller authentication:** Failed HTTP `Authorization` authentication answers `401` with `{"error":"invalid_client"}` and `WWW-Authenticate: Basic realm="persica"`. Unauthenticated callers, public clients, and failed `private_key_jwt` assertions without an `Authorization` header receive `400` with `{"error":"invalid_client"}`.
- **Audience visibility:** An authenticated confidential caller receives active metadata only for tokens issued to its own `client_id` or matching one of its configured `introspect_audiences`.
- **Response headers:** Every introspection response carries `Cache-Control: no-store`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`, and never emits CORS headers.

| Token state | HTTP status | Response JSON body |
| --- | --- | --- |
| Active signed access token (authorized caller) | `200` | `{"active":true,"scope":...,"authorization_details":[...],"client_id":...,"token_type":"Bearer" or "DPoP","exp":...,"iat":...,"auth_time":...,"acr":...,"amr":[...],"sub":...,"aud":...,"iss":...,"jti":...,"cnf":{"jkt":...} or {"x5t#S256":...},"act":{...}}` (`scope` omitted when empty; `authorization_details` present when granted; `auth_time`, `acr`, and `amr` present on interactive tokens; `cnf` present when DPoP-bound or mTLS-bound; `act` present on RFC 8693 exchanged tokens) |
| Active refresh token (authorized caller) | `200` | `{"active":true,"scope":...,"authorization_details":[...],"client_id":...,"exp":...,"iat":...,"auth_time":...,"acr":...,"amr":[...],"sub":...,"aud":...,"iss":...}` (`scope` omitted when empty; `authorization_details` present when granted) |
| Revoked, rotated, expired, tampered, unknown, or unauthorized token | `200` | `{"active":false}` (exact 16 bytes, zero extra members) |

## OpenID Connect UserInfo Endpoint

Relying parties retrieve scope-filtered principal claims at `GET /oauth2/userinfo` or `POST /oauth2/userinfo` per OpenID Connect Core 1.0 section 5.3 using Bearer (RFC 6750) or DPoP (RFC 9449) access tokens:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <access-token>' \
  https://127.0.0.1:8080/oauth2/userinfo
```

Token delivery, proof verification, and claim filtering follow these rules:

- **Token presentation:** `GET` accepts `Authorization: Bearer <token>` or `Authorization: DPoP <token>` with a single `DPoP` proof header. `POST` also accepts form-encoded `access_token`; supplying multiple methods answers `400 invalid_request`, and query-parameter tokens are rejected.
- **Grant verification:** The server verifies signature, issuer, expiry, live grant status via `Grants::resolve`, and `GrantKind`, refusing `client_credentials`, `token_exchange`, and `jwt_bearer` tokens with `401` (`WWW-Authenticate: Bearer`, `invalid_token`). Missing `openid` scope answers `403` with `insufficient_scope`.
- **Mutual TLS binding:** Tokens carrying `cnf.x5t#S256` must arrive on `[mtls]` with a verified client certificate whose SHA-256 DER thumbprint matches in constant time, or the request fails with `401 invalid_token` and emits `mtls_client_auth_failed`.
- **DPoP scheme matching:** Per RFC 9449 section 7.2, DPoP-bound tokens (`cnf.jkt`) presented via `Bearer` or form body fail with `401` and `WWW-Authenticate: DPoP error="invalid_token", algs="ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87"`. Unbound tokens presented via `Authorization: DPoP` also fail closed.
- **DPoP proof and nonce:** Valid DPoP requests verify `VerifiedDpopProof::verify_for_resource` against the resource-server `DPoP-Nonce` surface (`0x02`), consume single-use `jti` digests, and emit a proactive `DPoP-Nonce` on `200 OK` (or `401` with `invalid_dpop_proof`, or `use_dpop_nonce` plus `DPoP-Nonce`).
- **Response headers and claims:** Valid responses set `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, and exact-origin CORS headers. Claims include `sub`, plus `name` and `preferred_username` (`profile` scope) and `email` and `email_verified` (`email` scope).

## RP-Initiated End-Session Endpoint

Relying parties end an interactive browser session at `GET /oauth2/session/end` or `POST /oauth2/session/end` per OpenID Connect RP-Initiated Logout 1.0:

- **Automatic logout:** Triggers when no live session exists or when a verified `id_token_hint` (accepting expired provider-issued ID tokens, rejecting access tokens) matches the active session subject. Destroys the session, clears `__Host-persica-session` with `Max-Age=0`, and redirects `303` to the exact registered `post_logout_redirect_uri` (appending `state` when supplied) or renders `Page::SignedOut`.
- **Explicit confirmation:** When a live session exists without a subject-matching `id_token_hint`, renders the compiled logout confirmation form protected by the `__Host-persica-logout` double-submit cookie.
- **Fail-closed refusals:** Invalid parameters, mismatched `client_id`, invalid `id_token_hint`, missing or mismatched confirmation CSRF tokens, and unregistered `post_logout_redirect_uri` values answer `400` with `Page::Error`, zero `Location` header, and zero CORS headers.

## TOTP Enrollment Endpoints

Authenticated principals enroll an RFC 6238 TOTP authenticator (`SHA1` default or `SHA256`) and receive eight single-use recovery codes through `/oauth2/totp/enroll*`. Every route requires a live `__Host-persica-session` cookie (`401` otherwise), emits `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, and never admits CORS reads.

- **`GET /oauth2/totp/enroll`:** Validates `__Host-persica-session`, mints a 128-bit double-submit CSRF token in `__Host-persica-csrf` (`Secure; HttpOnly; SameSite=Lax; Path=/`), and mirrors it in `X-CSRF-Token`.
  - Serves zero-JS `Page::TotpEnroll` under `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` and `Referrer-Policy: no-referrer`, or JSON `{"subject","csrf_token"}` when `Accept: application/json`.
- **`POST /oauth2/totp/enroll/begin`:** Verifies `__Host-persica-session` and constant-time equality between `__Host-persica-csrf` and the `csrf` form field or `X-CSRF-Token` header (`403 invalid_csrf` on mismatch).
  - Accepts `application/x-www-form-urlencoded` or `application/json` with optional `algorithm` (`SHA1` or `SHA256`), stores a single-use challenge in `ChallengeStore`, and returns `challenge_id`, `algorithm`, `secret_base32`, and `otpauth_uri` (HTML or JSON).
- **`POST /oauth2/totp/enroll/confirm`:** Verifies session and double-submit CSRF, consumes the single-use `challenge_id`, and validates the 6-digit `code` via `carozo-crypto` (`400 invalid_challenge` or `400 invalid_code` on failure).
  - Persists the factor and hashed recovery codes atomically via `TotpStore::set_totp`, emits `totp_enrolled`, and returns eight plaintext recovery codes once (HTML or JSON `{"enrolled":true,"recovery_codes":[...]}`).

## WebAuthn Passkey Ceremony Endpoints

Routes under `/oauth2/webauthn/*` and `GET /assets/webauthn.js` handle discoverable resident passkey (`ES256` and `Ed25519`) authentication and enrollment. Every route answers `404 Not Found` when `[webauthn]` is absent, sets `X-Content-Type-Options: nosniff` (plus `Cache-Control: no-store` on `/oauth2/webauthn/*` and `Referrer-Policy: no-referrer` on HTML views and `/assets/webauthn.js`), and never emits CORS headers.

- **`GET /oauth2/webauthn/authenticate?handle=<handle>`:** Validates the parked handle and renders `Page::PasskeySignIn` loading `/assets/webauthn.js` under `Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` and `Referrer-Policy: no-referrer`. Enforces `form-action 'self'` because consent renders at `GET /oauth2/authorize/consent`.
- **`POST /oauth2/webauthn/authenticate/options`:** Requires `Content-Type: application/json` with `{"handle":"..."}` and a matching `__Host-persica-correlator` cookie.
  - Queries `Sessions::parked_sign_in_requirements`, mints a single-use 256-bit challenge, and returns `{"challenge_id","challenge","rp_id","user_verification"}` with `user_verification` set to `"required"` for `urn:carozo:acr:2` and `"preferred"` otherwise.
- **`POST /oauth2/webauthn/authenticate/finish`:** Requires `Content-Type: application/json` carrying base64url `challenge_id`, `credential_id`, `authenticator_data`, `client_data_json`, and `signature`.
  - Verifies `clientDataJSON`, `rpIdHash`, `UP` and `UV` flags, strict DER (`ES256`) or `Ed25519` signature, and monotonic `sign_count` (refusing cloned counters with `passkey_cloned`).
  - On success, sets `__Host-persica-session` and rotated `__Host-persica-correlator` cookies and returns `200` with consent metadata (`ok`, `handle`, `client`, `scopes`, optional `authorization_details_summary`, `subject`, `consent_action`, and `"consent_url": "/oauth2/authorize/consent"`), after which `/assets/webauthn.js` navigates to `/oauth2/authorize/consent`.
  - When `Sessions::admit` returns `Retrieved::InsufficientAcr` (for example, `UV=false` against `required_acr = urn:carozo:acr:2`), returns `200` with `{"redirect_to":"..."}` carrying `error=unmet_authentication_requirements`, `state`, and `iss` without setting a session cookie.
  - Failed assertions count against `AttemptLimiter` and return `401 access_denied`, or `429 temporarily_unavailable` with `Retry-After` when locked out.
- **`GET /oauth2/webauthn/enroll`:** Requires a live `__Host-persica-session` cookie, sets `__Host-persica-csrf` and `X-CSRF-Token`, and renders `Page::PasskeyEnroll` loading `/assets/webauthn.js` under static `script-src 'self'` CSP and `Referrer-Policy: no-referrer` (or JSON `{"subject","csrf_token"}` when `Accept: application/json`).
- **`POST /oauth2/webauthn/enroll/options`:** Requires `__Host-persica-session` and constant-time equality between `__Host-persica-csrf` and `X-CSRF-Token` (`403 invalid_csrf` otherwise). Mints a single-use 256-bit challenge and returns creation options advertising `ES256` (`-7`), `EdDSA` (`-8`), `residentKey: "required"`, `attestation: "none"`, and `excludeCredentials`.
- **`POST /oauth2/webauthn/enroll/finish`:** Requires `__Host-persica-session`, double-submit CSRF, and `Content-Type: application/json` carrying `challenge_id`, `attestation_object`, `client_data_json`, and optional `label`. Decodes CBOR and `COSE_Key` inside `carozo`, persists atomically via `PasskeyStore::register_passkey`, emits `passkey_enrolled`, and returns `200` with `{"enrolled":true,"credential_id":"..."}` (or `400 invalid_request` or `400 passkey_refused`).

## Revocation Latency Contract

Revocation visibility follows a two-tier latency guarantee:

- **Immediate after commit:** `POST /oauth2/token` refresh rotation, `POST /oauth2/introspect`, and `GET` or `POST /oauth2/userinfo` read grant revocation state directly from `Grants`, so revoking a grant (or triggering code or refresh replay revocation) takes effect immediately once the revocation commits.
- **Bounded by access-token lifetime for offline verifiers:** Resource servers that verify signed `at+jwt` tokens locally against `/oauth2/jwks` without calling `/oauth2/introspect` accept a revoked access token until its `exp` claim expires (`policy.access_token_lifetime_seconds` or the client `access_token_lifetime_seconds` override).

See [Revoke and Introspect Tokens](../how-to/revoke-and-introspect-tokens.md) for operational procedures and rollback steps.

## Cross-Origin Resource Sharing Rules

Per RFC 9700 section 2.6, RFC 7009 section 2.3, and OpenID Connect Core 1.0 section 5.3.1, the optional `[cors]` table governs cross-origin reads on admitted endpoints. It forbids cross-origin reads on `/oauth2/par`, `/oauth2/authorize`, `/oauth2/authorize/consent`, `/oauth2/introspect`, `/oauth2/session/end`, `/oauth2/totp/*`, `/oauth2/webauthn/*`, and `/assets/*`:

| Route path | Cross-origin read policy |
| --- | --- |
| `/oauth2/token` | Admitted for exact registered origins |
| `/oauth2/revoke` | Admitted for exact registered origins |
| `/oauth2/userinfo` | Admitted for exact registered origins |
| `/.well-known/oauth-authorization-server` | Admitted for exact registered origins |
| `/.well-known/openid-configuration` | Admitted for exact registered origins |
| `/oauth2/jwks` | Admitted for exact registered origins |
| `/oauth2/par` | Never admitted |
| `/oauth2/authorize` and `/oauth2/authorize/consent` | Never admitted |
| `/oauth2/introspect` | Never admitted |
| `/oauth2/session/end` | Never admitted |
| `/oauth2/totp/enroll`, `/oauth2/totp/enroll/begin`, and `/oauth2/totp/enroll/confirm` | Never admitted |
| `/oauth2/webauthn/*` | Never admitted |
| `/assets/persica.css`, `/assets/override.css`, and `/assets/webauthn.js` | Never admitted |

Responses on CORS-admitted routes follow these header and preflight rules:

- **Exact origin matching:** Admitted routes echo the matched registered origin in `Access-Control-Allow-Origin` and always include `Vary: Origin`. Matching requires an exact canonical origin (scheme, host, and port), and duplicate `Origin` headers match nothing.
- **Exposed headers and restrictions:** Matched responses on `/oauth2/token` and `/oauth2/userinfo` also set `Access-Control-Expose-Headers: DPoP-Nonce, WWW-Authenticate` per RFC 9449 section 8. Responses never emit wildcard `*` origins or `Access-Control-Allow-Credentials`.
- **Preflight refusal:** `OPTIONS` returns `405` with an `allow` header on every route, including CORS-admitted routes. Browsers submit `POST` form token exchanges and public revocations directly without a preflight request.

## Readiness and Liveness Endpoints

Operators monitor process liveness at `/healthz` and capability readiness at `/readyz`.

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/readyz
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/healthz
```

The `/healthz` route always returns HTTP `200` with `content-type: application/json` and `{"status":"ok"}` while the process accepts connections. It never checks storage or signing so that orchestrators do not restart healthy processes during downstream outages.

The `/readyz` route uses the signing check for the current publication. With `[store]`, each probe verifies the issuer, schema, transaction mode, recovery state, and publication revisions. A replica has 2 seconds to confirm readiness. A revision change requires the replica to adopt the new publication before it can return HTTP `200`.

| Store mode | HTTP status | Response JSON body |
| --- | --- | --- |
| In-memory (ready) | `200` | `{"status":"ready","checks":{"signing":"ok"}}` |
| In-memory (unready) | `503` | `{"status":"unready","checks":{"signing":"unavailable"}}` |
| PostgreSQL (ready) | `200` | `{"status":"ready","checks":{"signing":"ok","store":"ok"}}` |
| PostgreSQL (local key unavailable) | `503` | `{"status":"unready","checks":{"signing":"unavailable","store":"ok"}}` |
| PostgreSQL (store unreachable) | `503` | `{"status":"unready","checks":{"signing":"ok","store":"unavailable"}}` |

## Runtime Connection and Memory Bounds

Every network-reachable surface and in-memory adapter enforces explicit concurrency, time, and memory ceilings.

| Surface | Bound | Enforcement behavior |
| --- | --- | --- |
| Concurrent connections | 1,024 permits (configurable via `server.max_connections`, 1 to 16,384) | Permit acquired before TLS handshake; excess connections close immediately with zero bytes written. Completed connection tasks are reaped continuously; failed `accept` pauses 100 ms. |
| TLS handshake deadline | 10 seconds | Connection closes if TLS 1.3 handshake does not finish within 10 seconds. |
| First request head deadline | 10 seconds | Connection closes if the first HTTP/2 request headers do not arrive within 10 seconds. |
| Idle HTTP/2 connection timeout | 60 seconds | Connection closes after 60 seconds with no in-flight streams. |
| Maximum connection lifetime | 1,800 seconds | Every connection closes after 30 minutes regardless of activity. |
| Request body size (`POST`) | 65,536 bytes | Returns `413` with no body; never buffers beyond the limit. |
| Request body read deadline (`POST`) | 15 seconds | Returns `408` with no body and closes the connection. |
| HTTP/2 connection parameters | 100 concurrent streams, 32 KiB max header list, 16 KiB max frame size | Fixed per-connection HTTP/2 limits (32 KiB header list accommodates `ML-DSA-87` DPoP headers) with 30-second keep-alive probe interval and 10-second keep-alive timeout. |
| Argon2id credential pool | 4 permits, 100 ms permit wait | Runs on a blocking pool; returns `429` with `Retry-After: 1` when wait expires. Bounds peak Argon2 memory to 76.56 MiB at the 19.14 MiB floor (256 MiB at the 64 MiB ceiling) and 0 bytes while idle. |
| Client registrations | 4,096 in memory or 12,800 in PostgreSQL, with at most 1,024 distinct scopes across all clients | The server rejects a registration or replacement that exceeds a limit with HTTP `503` and preserves the previous policies. Startup rejects an oversized registry. |
| `MemoryAttemptLimiter` | 4,096 principal names | Sweeps expired windows periodically and under pressure; when full, evicts oldest non-exhausted window first (falling back to oldest window) so unknown-name floods never lock out valid principals. |
| `MemorySessions` | 16,384 parked requests, 16,384 sessions | Sweep-then-refuse policy using explicit `now`; sweeps expired entries when full and returns `Unavailable` if live entries fill every slot, never evicting active flows or live sessions. |
| `MemoryChallengeStore` and `MemoryParStore` | 16,384 pending ceremony challenges, 16,384 pushed authorization requests | Independent bounded stores with sweep-then-refuse via explicit `now`; never evict live ceremony challenges or live PAR handles. |
| `MemoryGrants` and `MemoryReplayStore` | 16,384 grants, 65,536 token records, 65,536 replay JTI entries | Independent locks for grants and replay tracking; purges revoked grants, expired grants, expired access tokens, and expired replay JTI entries first, returning `Unavailable` if live entries fill every slot. |
| `MemoryAuditSink` | 16,384 audit records | Bounded FIFO ring buffer keeping monotonic sequence numbers; evicts oldest records when full. |
| `RateLimiter` | 16,384 tracked peer buckets per surface (64 shards of 256 buckets) | Fixed 60-second windows keyed strictly by accepted socket IP (exact `/32` for IPv4, `/64` prefix for IPv6, ignoring forwarding headers); evicts expired windows and oldest non-limited buckets per shard when full. |
| `MemoryQuotaLimiter` | 4,096 tracked authenticated clients (16 shards of 256 buckets) | Fixed 60-second post-authentication per-`ClientIdentifier` token issuance windows; sweeps expired windows before returning `Unavailable` when a shard fills. |
| `MemoryTrustedIssuerRegistry` and `CachedExternalKeyDirectory` | 256 trusted issuers, 64 cached remote JWK sets, 65,536-byte JWKS body cap, 5-second outbound timeout | Outbound JWKS fetches use TLS 1.3 (`h2`-only default or opt-in single-use hardened HTTP/1.1 fallback via `federation.allow_http1_fallback`) with single-resolution DNS pinning, global-unicast IP filtering, zero `3xx` redirects, `60s`-to-`3600s` cache TTL clamping, singleflight coalescing, and per-issuer refresh cooldown. |
| `HttpClientMetadataResolver` | 256 positive CIMD cache entries (`60s` to `3,600s` TTL, default `300s`), 512 negative cache entries (`30s` TTL), 32,768-byte body cap, 5-second outbound timeout, 5-failure `30s` per-host circuit breaker | Outbound CIMD fetches enforce `[cimd]` trust mode and `denied_hosts` before dialing over TLS 1.3 (`h2`-only default or opt-in single-use hardened HTTP/1.1 fallback via `cimd.allow_http1_fallback`) with single-resolution DNS pinning, global-unicast IP filtering, zero `3xx` redirects, and detached singleflight coalescing. |
| `[mtls]` client certificate bounds | 16 KiB max leaf DER, 5-certificate max chain, 64 max extensions, 64 max SAN entries, 1 MiB max per CA bundle file | Enforced on `MtlsServer` (concurrent cap via `mtls.max_connections`, `1` to `16,384`) and during atomic live trust-bundle reloads; rejects CA leaves, expired or not-yet-valid leaves, and EKU extensions lacking `id-kp-clientAuth`. |

## Isolated Administrative and Metrics Listener

When `[admin]` is configured, a dedicated TLS 1.3 and HTTP/2 listener serves `/admin/v1/*`, `/metrics`, and optional unary gRPC on `admin.listen` under the same connection, timeout, and body caps as the public listener.

- **Authentication and rate limits:** Every request enforces per-peer `[rate_limit].admin_requests_per_minute` and constant-time Bearer verification against the live `AdminTokenRing` (`admin.token_verifier`, rotated atomically on `SIGHUP`). Auth failures answer `401` with `WWW-Authenticate: Bearer realm="persica-admin"`, or gRPC `UNAUTHENTICATED`.
- **Optional gRPC multiplexing:** Setting `admin.grpc_enabled = true` multiplexes unary gRPC alongside the HTTP and JSON routes on `admin.listen`.
- **Headers and JSON strictness:** All responses omit CORS headers and set `Cache-Control: no-store`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`. JSON `POST` and `PUT` routes require `Content-Type: application/json` (`415` otherwise) and reject unknown fields (`400`).

| Method | Route path | Possible responses |
| --- | --- | --- |
| `GET` | `/admin/v1/clients` | `200` with paginated non-secret client list (`limit` 1 to 200, optional `after`), `400`, `401`, `429`, or `503` |
| `POST` | `/admin/v1/clients` | `201` with created client view (including `authorization_details_types` and `delegation_policy.id_jag_targets`; refreshes discovery `scopes_supported` and `authorization_details_types_supported`), `400`, `401`, `409` (`already_exists`), `415`, `429`, or `503` |
| `GET` | `/admin/v1/clients/{client_id}` | `200` with client view, `401`, `404`, `429`, or `503` |
| `PUT` | `/admin/v1/clients/{client_id}` | `201` on creation or `200` on idempotent replacement with client view (including `authorization_details_types` and `delegation_policy.id_jag_targets`; refreshes discovery `scopes_supported` and `authorization_details_types_supported`; emits `admin_client_registered` or `admin_client_updated`; rejects mismatched body `identifier`), `400`, `401`, `415`, `429`, or `503` |
| `PUT` | `/admin/v1/clients/{client_id}/jwks` | `200` with updated client view after atomic public JWKS replacement (`admin_client_jwks_updated`), `400`, `401`, `404`, `409` (`not_private_key_jwt`), `415`, `429`, or `503` |
| `PUT` | `/admin/v1/clients/{client_id}/status` | `200` with `{"client_id","status","revoked_grants"}` after updating lifecycle status (`"active"` or `"suspended"`) and atomically revoking active grants on suspension (`client_status_changed`), `400` (`invalid_client_status`), `401`, `404`, `415`, `429`, or `503` |
| `DELETE` | `/admin/v1/clients/{client_id}` | `204` (refreshes discovery `scopes_supported` and `authorization_details_types_supported`), `401`, `404`, `429`, or `503` |
| `GET` | `/admin/v1/trusted-issuers` | `200` with paginated trusted issuer list (`limit` 1 to 200, optional `after`), `400`, `401`, `429`, or `503` |
| `POST` | `/admin/v1/trusted-issuers` | `201` with created trusted issuer view (including `"id_jag"` in `allowed_grants`; emits `trusted_issuer_registered`), `400`, `401`, `409` (`already_exists`), `415`, `429`, or `503` |
| `GET` | `/admin/v1/trusted-issuers/{id}` | `200` with trusted issuer view, `401`, `404`, `429`, or `503` |
| `PUT` | `/admin/v1/trusted-issuers/{id}` | `201` on creation or `200` on idempotent replacement (including `"id_jag"` in `allowed_grants`; emits `trusted_issuer_registered` or `trusted_issuer_updated`; rejects mismatched body `id`), `400`, `401`, `409` (`already_exists` on `issuer_url` conflict), `415`, `429`, or `503` |
| `DELETE` | `/admin/v1/trusted-issuers/{id}` | `204` (`trusted_issuer_deleted`), `401`, `404`, `429`, or `503` |
| `GET` | `/admin/v1/principals` | `200` with paginated non-secret principal list (`limit` 1 to 200, optional `after`), `400`, `401`, `429`, or `503` |
| `POST` | `/admin/v1/principals` | `201` with created principal view (never echoes Argon2id verifier), `400`, `401`, `409` (`already_exists`), `415`, `429`, or `503` |
| `GET` | `/admin/v1/principals/{principal_id}` | `200` with principal view, `401`, `404`, `429`, or `503` |
| `PUT` | `/admin/v1/principals/{principal_id}` | `201` on creation or `200` on atomic update with non-secret principal view (omitting `verifier` preserves the existing password on update and returns `400 verifier_required` on insert; preserves enrolled TOTP and passkeys; emits `admin_principal_registered` or `admin_principal_updated`), `400`, `401`, `409` (`already_exists` on sign-in name conflict), `415`, `429`, or `503` |
| `DELETE` | `/admin/v1/principals/{principal_id}` | `204`, `401`, `404`, `429`, or `503` |
| `GET` | `/admin/v1/principals/{principal_id}/factors` | `200` with non-secret factor metadata (`totp_enrolled`, `totp_algorithm`, `recovery_codes_remaining`, and `passkeys` summary list), `401`, `404`, `429`, or `503` |
| `DELETE` | `/admin/v1/principals/{principal_id}/passkeys/{credential_id}` | `204` after removing the passkey (emits `passkey_deleted`), `401`, `404`, `429`, or `503` |
| `DELETE` | `/admin/v1/principals/{principal_id}/totp` | `204` after removing the TOTP factor and all remaining recovery codes (emits `totp_deleted`), `401`, `404`, `429`, or `503` |
| `DELETE` | `/admin/v1/lockouts/{principal_name}` | `204` after clearing any active lockout window, `401`, `429`, or `503` |
| `GET` | `/admin/v1/keys` | `200` with `active_kid` and read-only lifecycle metadata (`status`, timestamps, `retire_at_ms`), `401`, `429`, or `503` |
| `POST` | `/admin/v1/keys/stage` | `200` after validating mode-`0600` `<kid>.pem` and publishing in `/oauth2/jwks`, `400`, `401`, `409` (including `key_capacity` or `publication_changed`), `415`, `429`, or `503` |
| `POST` | `/admin/v1/keys/promote` | `200` after switching active signing to `<kid>` and demoting previous key to `verify_only`, `400`, `401`, `404`, `409`, `415`, `429`, or `503` |
| `POST` | `/admin/v1/keys/retire` | `200` after retiring `<kid>` once `retire_at_ms` elapses, `400`, `401`, `404`, `409` (`retention_not_elapsed` or `cannot_retire_active_key`), `415`, `429`, or `503` |
| `GET` | `/admin/v1/audit` | `200` with bounded `AuditPage` (`limit` 1 to 200, `after_seq`, `event`, `since_ms`, `until_ms`), `400`, `401`, `429`, or `503` |
| `GET` | `/admin/v1/tls` | `200` with active leaf certificate SHA-256 fingerprint, `not_before_ms`, `not_after_ms`, and `chain_len`, `401`, or `429` |
| `POST` | `/admin/v1/tls/reload` | `200` with active certificate metadata after staged all-or-nothing validation and atomic commit of `[tls]` leaf certificates and any configured `[mtls]` trust bundles (`mtls_trust_bundles_reloaded` and `persica_mtls_trust_bundle_reloads_total{outcome}`; in `tls.mode = "acme"` with `[mtls]`, reloads `[mtls]` trust bundles without rotating ACME leaves), `400` (`invalid_mtls_trust_bundle` or `invalid_tls_certificate`), `401`, `429`, or `503` (`tls_bootstrap_pending` or `tls_reload_unavailable`) |
| `GET` | `/metrics` | `200` with Prometheus `0.0.4` text exposition (`text/plain; version=0.0.4; charset=utf-8`), `401`, or `429` |

### Optional Administrative gRPC Surface

Setting `admin.grpc_enabled = true` enables unary gRPC over HTTP/2 on the isolated `[admin]` listener; when omitted or `false`, gRPC paths fall through to the HTTP router and return `404`.

- **Administrative contract:** [admin.proto](../../proto/persica/admin/v1/admin.proto) defines `persica.admin.v1.AdminService` with unary parity across every `/admin/v1/*` operation, including `authorization_details_types`, `IdJagTarget` on `DelegationPolicy`, `GRANT_TYPE_ID_JAG` on `TrustedIssuer`, `SetClientStatus`, `CreateTrustedIssuer`, `PutTrustedIssuer`, `GetTrustedIssuer`, `ListTrustedIssuers`, `DeleteTrustedIssuer`, `PutClient`, `PutPrincipal`, and `ReloadTlsCertificate` (matching `POST /admin/v1/tls/reload` staged `[tls]` and `[mtls]` reload semantics).
- **Health contract:** [health.proto](../../proto/grpc/health/v1/health.proto) defines `grpc.health.v1.Health/Check` for live readiness probing.

Every gRPC call enforces the following transport and wire rules before mutating or reading state:

- **Authentication and rate limiting:** Every RPC, including `grpc.health.v1.Health/Check`, enforces per-peer `[rate_limit].admin_requests_per_minute` and constant-time Bearer token verification on the `authorization` metadata header before reading request frames.
- **Framing and media type:** Requests must use `POST` with `Content-Type: application/grpc` or `application/grpc+proto` and optional `TE: trailers`. Each unary body must contain exactly one uncompressed length-prefixed frame (`flag = 0`); truncated frames, trailing bytes, or flags greater than `1` return `INVALID_ARGUMENT`.
- **Compression refusal:** Any `grpc-encoding` header other than `identity` and any compressed frame flag (`1`) fail closed with `UNIMPLEMENTED` before decoding payloads. Responses always advertise `grpc-accept-encoding: identity`.
- **Timeout clamping:** The `grpc-timeout` header accepts 1 to 8 ASCII digits plus one unit (`H`, `M`, `S`, `m`, `u`, or `n`) and clamps to the lower of the body read timeout (`15` seconds) and `30` seconds. Malformed headers return `INVALID_ARGUMENT`, and expired budgets return `DEADLINE_EXCEEDED`.
- **Strict Proto3 bounds and decoding:** Request bodies cap at `65,536` bytes including the 5-byte gRPC frame header (`RESOURCE_EXHAUSTED`), with submessage depth `8`, `256` scanned fields, and `256` repeated items. Unknown field tags and duplicate singular or `oneof` fields fail closed with `INVALID_ARGUMENT`.
- **Health probing and omitted surfaces:** `grpc.health.v1.Health/Check` accepts `""` or `"persica.admin.v1.AdminService"`, returns `SERVING` or `NOT_SERVING` from live readiness checks, and returns `NOT_FOUND` for unknown service names. Server reflection and streaming RPCs (including `Health/Watch`) are omitted and return `UNIMPLEMENTED`.
- **Security headers and zero CORS:** Every response emits zero CORS headers and includes `content-type: application/grpc+proto`, `grpc-accept-encoding: identity`, `cache-control: no-store`, `pragma: no-cache`, and `x-content-type-options: nosniff`. Successful replies deliver `grpc-status: 0` in HTTP/2 trailers; errors use HTTP `200` `Trailers-Only` headers carrying `grpc-status`, percent-encoded static ASCII `grpc-message` codes, and `retry-after` on rate limits.

The administrative gRPC adapter maps outcomes strictly onto the following closed gRPC status codes:

| gRPC status code | Wire value | Trigger condition |
| --- | --- | --- |
| `OK` | `0` | Unary RPC completed and returned a length-prefixed Proto3 payload with `grpc-status: 0` trailer. |
| `INVALID_ARGUMENT` | `3` | Malformed HTTP method, `TE`, `grpc-timeout`, unary frame, Proto3 wire syntax, unknown or duplicate field, or invalid domain field. |
| `DEADLINE_EXCEEDED` | `4` | Clamped `grpc-timeout` or body read deadline expired before the RPC finished. |
| `NOT_FOUND` | `5` | Target client, trusted issuer, principal, factor, signing key, or `Health/Check` service name does not exist. |
| `ALREADY_EXISTS` | `6` | Client identifier, trusted issuer identifier or `issuer_url`, principal subject or name, or signing key already exists. |
| `RESOURCE_EXHAUSTED` | `8` | Per-peer administrative rate limit exceeded (sets `retry-after`) or request body exceeded `65,536` bytes including the 5-byte gRPC frame header. |
| `FAILED_PRECONDITION` | `9` | Resource lifecycle state forbids the operation (for example, premature key retirement or non-`private_key_jwt` JWKS update). |
| `UNIMPLEMENTED` | `12` | Unknown RPC path (including reflection and `Health/Watch`), unsupported `Content-Type` subtype, or compressed request encoding. |
| `INTERNAL` | `13` | Internal invariant failure inside the administrative surface. |
| `UNAVAILABLE` | `14` | Backing store, key publication, or TLS certificate state is unavailable. |
| `UNAUTHENTICATED` | `16` | Missing, malformed, or mismatched administrative Bearer token. |

### Published Prometheus Metric Families

`GET /metrics` exposes fixed-cardinality metric families whose labels come exclusively from closed enums (never client IDs, principal IDs, IP addresses, key IDs, or raw paths):

| Metric name | Type | Closed labels |
| --- | --- | --- |
| `persica_http_requests_total` | Counter | `surface`, `route`, `status_class` |
| `persica_http_request_duration_seconds` | Histogram | `surface`, fixed `le` buckets (`0.001` through `5.0`, `+Inf`) |
| `persica_grpc_requests_total` | Counter | `method` (closed `GrpcMethod` labels including `unknown`), `code` (closed `GrpcCode` labels) |
| `persica_grpc_request_duration_seconds` | Histogram | Fixed `le` buckets (`0.001` through `5.0`, `+Inf`) |
| `persica_auth_attempts_total` | Counter | `outcome` (`succeeded`, `refused`, `locked`, `busy`) |
| `persica_tokens_issued_total` | Counter | `kind` (`access`, `id`, `refresh`) |
| `persica_rate_limited_total` | Counter | `surface` (`public`, `admin`) |
| `persica_audit_events_total` | Counter | `event` (closed `AuditEventKind` names) |
| `persica_audit_sink_errors_total` | Counter | None |
| `persica_active_connections` | Gauge | `surface` (`public`, `admin`) |
| `persica_signing_keys_published` | Gauge | None |
| `persica_ready` | Gauge | None (`1` ready, `0` unready) |
| `persica_tls_certificate_not_after_timestamp_seconds` | Gauge | None |
| `persica_tls_certificate_reloads_total` | Counter | None |
| `persica_mtls_trust_bundle_reloads_total` | Counter | `outcome` (`succeeded`, `failed`) |
| `persica_telemetry_dropped_spans_total` | Counter | None (total OpenTelemetry trace spans dropped due to queue saturation or export failure) |
