# HTTP Endpoints

Persica serves HTTP/2 over TLS 1.3. Clients must negotiate `h2` with ALPN. Use the exact issuer and endpoint addresses from [discovery](#discovery-metadata-endpoints). Check [OpenID Connect compatibility](conformance-profile.md) before registering a client.

## Endpoint Route Summary

The public listener serves these routes. Follow a link for request fields and responses.

- **Find the provider.** Read [discovery metadata](#discovery-metadata-endpoints) and the [public key set](#public-key-set-endpoint).
- **Sign in.** [Push a request](#pushed-authorization-request-endpoint) or open [authorization](#authorization-request-processing) in a browser. The browser handles [consent](#consent-decision-submission), [TOTP](#totp-enrollment-endpoints), [passkeys](#webauthn-passkey-ceremony-endpoints), and [logout](#rp-initiated-end-session-endpoint).
- **Use a token.** [Request or refresh tokens](#token-exchange-workload-federation-and-refresh-endpoint), [read UserInfo](#openid-connect-userinfo-endpoint), [introspect a token](#token-introspection-endpoint), or [revoke a grant](#token-revocation-endpoint).
- **Check the service.** Compare [liveness and readiness](#readiness-and-liveness-endpoints), [connection limits](runtime-limits.md), and [browser origin rules](#cross-origin-resource-sharing-rules).

The [mutual TLS listener](configuration.md#mutual-tls-listener) accepts only PAR, token, revocation, introspection, UserInfo, and health requests. A separate [administrative listener](#isolated-administrative-and-metrics-listener) serves REST, gRPC, and metrics.

### Common Responses

Paths match exactly. A missing route returns `404`. An unsupported method returns `405` with `Allow`. Send OAuth forms as `application/x-www-form-urlencoded`.

- **`408` or `413`.** The server returns an empty body when a request body takes more than 15 seconds or exceeds 65,536 bytes. A read timeout also closes the connection.
- **`429`.** Check `Retry-After` and the [request limits](../how-to/configure-lockout-and-rate-limits.md). The public peer limit exempts discovery, public keys, health checks, and static assets.
- **`503`.** A required service can be unavailable. Check [replica health](failure-analysis.md) before retrying. A failed response alone cannot establish whether a write took effect.

## Discovery Metadata Endpoints

`GET /.well-known/openid-configuration` and `GET /.well-known/oauth-authorization-server` return the same JSON metadata with HTTP `200`. The [local issuer](../tutorials/local-quickstart.md#find-the-issuer-and-signing-key) returns these fields among others.

```json
{
  "issuer": "https://127.0.0.1:8080",
  "authorization_endpoint": "https://127.0.0.1:8080/oauth2/authorize",
  "token_endpoint": "https://127.0.0.1:8080/oauth2/token",
  "jwks_uri": "https://127.0.0.1:8080/oauth2/jwks",
  "id_token_signing_alg_values_supported": ["ES256"],
  "code_challenge_methods_supported": ["S256"]
}
```

`issuer` matches `server.issuer` byte for byte. The rest of the response reflects the current registration, policy, and key publication.

- With mutual TLS, `mtls_endpoint_aliases` gives the URLs for PAR, token, revocation, introspection, and UserInfo. Discovery also announces certificate binding and both client certificate authentication methods.
- With [client metadata resolution](configuration.md#client-metadata-documents), `client_id_metadata_document_supported` is `true`. Otherwise the field is absent.
- `authorization_details_types_supported` lists the distinct detail types from registered clients and client metadata policy in sorted order when any are configured.

## Public Key Set Endpoint

`GET /oauth2/jwks` returns HTTP `200` and a JSON Web Key Set (JWKS). In the [local example](../../config/example.toml), the response contains one public key.

```json
{
  "keys": [
    {
      "kty": "EC",
      "crv": "P-256",
      "x": "HH1esLMp-8NVFtsLzMloyRgY_WZgskdiJJKz4fx00E4",
      "y": "jS7lzj34LsVp-23cPAWoL3BIqecEHfyoIWXJ3CXlepk",
      "use": "sig",
      "alg": "ES256",
      "kid": "es256-fixture"
    }
  ]
}
```

Match the signature's `kid` to an appropriate verification key. Check the algorithm against your own allowed set. The publication includes `use`, `alg`, and `kid`. EC keys include `crv`, `x`, and `y`. Ed25519 keys use `OKP` with `crv` and `x`. ML-DSA keys use `AKP` with `pub`.

Discovery and the JWKS share a publication. Two requests can straddle a [key change](../how-to/rotate-signing-keys.md). A PostgreSQL replica checks the shared revisions before each response. If it cannot read or adopt the current publication, both routes return `503` with `Cache-Control: no-store`.

## Interactive Authorization Endpoint

An application starts the request and receives the redirect. Persica hosts the sign-in and consent forms. For an application callback and ID token checks, see [Connect a Web Application](../how-to/connect-a-web-app.md).

### Authorization Request Processing

Use `GET /oauth2/authorize` with a query or `POST /oauth2/authorize` with a form and no query. A cross-site POST can omit the [`SameSite=Lax` session cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#lax). Use top-level GET navigation to resume a session from another site.

- For a direct request, send `response_type=code`, `client_id`, `redirect_uri`, `code_challenge`, and `code_challenge_method=S256`. The redirect must match a [registered address](configuration.md#redirect-and-logout-addresses). Only the port on a native HTTP loopback redirect can vary.
- For a [pushed request](#pushed-authorization-request-endpoint), send only `client_id` and `request_uri`.
- Send a fresh `state` and check it on return. For OpenID Connect, request `openid` and use a fresh `nonce`. Scope names are case-sensitive.
- Keep sign-in and consent fields out of the initial form. A mixed form or a POST with a query returns `400` without a redirect.

A URL as `client_id` requires [Client ID Metadata Documents](configuration.md#client-metadata-documents). When disabled, the server refuses the URL with `400` before any fetch. When enabled, the consent page shows the client origin and full URL. It flags Punycode labels that start with `xn--`.

#### Permissions and Resources

Without `scope` or `authorization_details`, the request uses the client's registered scopes. With details and no `scope`, the scope set is empty. Repeat `resource` to select several registered audience URIs. An unregistered or invalid resource produces `invalid_target`.

`authorization_details` is a JSON array of up to eight objects and 4,096 bytes. The depth limit is four. Each object allows eight extension keys. Keys must be unique. Each `type` must be allowed for the client and each `locations` URI must belong to its audience. Invalid details produce `invalid_authorization_details`. The consent page displays the requested permissions, including extension fields.

#### Sessions and Authentication Strength

A live session can proceed to consent. A missing or expired session requires sign-in. `max_age` limits the age of authentication. `acr_values` lists up to eight space-separated values in 512 bytes. The server selects the first supported value, `urn:carozo:acr:1` or `urn:carozo:acr:2`.

An unsupported list or an authentication result below the required level can return `unmet_authentication_requirements`. With `prompt=none`, the server cannot show a form. A redirect can report `login_required`, `consent_required`, `account_selection_required`, or `unmet_authentication_requirements`.

### Sign-In Form Submission

The sign-in page submits `handle`, `username`, `password`, and an optional `totp` to `POST /oauth2/authorize`. The handle must match the correlator cookie. Passwords over 512 bytes and malformed second factors fail before a password check. A valid password is required before consuming a TOTP step or recovery code.

| Credential | `acr` suffix | `amr` |
| --- | --- | --- |
| Password | `1` | `pwd` |
| Password and TOTP | `2` | `pwd`, `otp`, `mfa` |
| Password and recovery code | `2` | `pwd`, `mfa` |

Successful sign-in sets the session cookie, rotates the correlator, and normally returns the consent page with `200`. The password and TOTP forms work without JavaScript. A configured [passkey](#webauthn-passkey-ceremony-endpoints) offers another route.

### Consent Decision Submission

After passkey sign-in, `GET /oauth2/authorize/consent` reads the session and correlator cookies. The request takes no query parameters. Displaying consent leaves the request pending.

The form sends `handle` and `decision` (`approve` or `deny`) to `POST /oauth2/authorize`. The rotated correlator must match. Either choice consumes the request. Repeating the submission returns `400`.

### Authorization Redirect Responses

The server returns `303` with a `Location` header. It preserves any registered query and appends form-encoded response parameters.

- Approval adds `code`. Denial adds `error=access_denied`.
- Both include `iss` and return `state` if supplied. Check both values before processing the response.

### Authorization Refusal Matrix

A local refusal keeps the browser on Persica. A redirect sends the error to the validated callback.

- **`400` without `Location`.** An invalid client or redirect, malformed form, or rejected credentials produces an error page. A credential failure uses `access_denied` without naming the failed factor.
- **`303` with `error`.** After validating the destination, the server can redirect a response type, PKCE, scope, or other authorization error. Check `iss` and the returned `state` when present.
- **`429` with `Retry-After`.** Lockout and a busy password checker produce `temporarily_unavailable`. [Check the audit event](../how-to/configure-lockout-and-rate-limits.md#identify-the-limit) to distinguish them.

### Authorization Cookie Attributes and Limits

All four cookies use `Secure`, `HttpOnly`, `SameSite=Lax`, and `Path=/` without `Domain`.

- `__Host-persica-correlator` ties the sign-in or consent form to the parked request.
- `__Host-persica-session` identifies the authenticated session.
- `__Host-persica-logout` protects the logout confirmation.
- `__Host-persica-csrf` protects factor enrollment.

Active cookies omit `Max-Age`. [Browser session restore](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#expiresdate) can preserve them. [Complete logout](#rp-initiated-end-session-endpoint) to clear the session cookie.

The parser accepts 4,096 bytes per `Cookie` header, 16,384 bytes overall, and 64 cookies. A name can use 64 bytes and a value 256 bytes. Duplicate target names and oversized headers fail lookup. The parser skips oversized unrelated entries.

### Compiled HTML Pages, Branding, and Security Headers

HTML uses UTF-8, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff`. The server escapes dynamic text in the page.

Every Content Security Policy uses `default-src 'none'`, `style-src 'self'`, `frame-ancestors 'none'`, and `base-uri 'none'`. Pages also set `form-action 'self'` except consent and logout confirmation, which can redirect to a client. Passkey pages and passkey-enabled sign-in add `script-src 'self'` and `connect-src 'self'`.

`GET /assets/persica.css` serves the base styles. The optional [branding stylesheet](configuration.md#sign-in-branding) at `/assets/override.css` follows it. Passkey pages load `/assets/webauthn.js`. Enabled assets use `Cache-Control: public, max-age=300`, `nosniff`, and `no-referrer`. Disabled assets return `404`.

## Pushed Authorization Request Endpoint

`POST /oauth2/par` accepts the [authorization fields](#authorization-request-processing) and [client authentication](#client-authentication) in a back-channel request. Omit `request` and `request_uri`. The server validates the redirect, resources, authentication strength, and requested permissions before issuing a handle.

- **`201`.** The JSON response contains `request_uri` and `expires_in` in seconds. The URI starts with `urn:ietf:params:oauth:request_uri:` followed by a 43-character opaque handle. The default lifetime is 60 seconds. Keep the entire URI.
- **`400`.** Check the JSON `error`, for example `invalid_target`, `invalid_authorization_details`, or `unmet_authentication_requirements`. If the request has both `dpop_jkt` and a `DPoP` proof, the keys must match. See [proof challenges](#proof-and-certificate-binding).
- **`401`.** Check the HTTP authorization header and registered authentication method.

PAR responses use `Cache-Control: no-cache, no-store`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`. At authorization, either request method can consume the handle once for the bound client. Extra parameters and expired handles return `400` without a redirect. See [Push an Authorization Request](../how-to/push-authorization-requests.md).

## Token Exchange, Workload Federation, and Refresh Endpoint

`POST /oauth2/token` accepts a form with one `grant_type`. Send the parameters for the selected grant. A `resource` value narrows the target audience. Repeat it for multiple targets. An invalid target returns `400 invalid_target`.

### Client Authentication

Use one [registered authentication method](configuration.md#client-authentication) for the token, PAR, revocation, or introspection endpoint. Introspection requires a confidential client.

- **Public client.** Send `client_id`.
- **Shared secret.** Send HTTP Basic credentials. The server rejects a `client_secret` form field.
- **Private key JWT.** Send `client_assertion_type` and a [signed client assertion](../how-to/configure-services-par-and-dpop.md#sign-the-request). Use the exact issuer as the only audience. The registered key must be within its validity interval.
- **Mutual TLS.** Use the advertised endpoint alias. Send `client_id` and present a certificate matching the registered identity or thumbprint.

The JWT bearer and exchange grants also accept [federated workload authentication](../how-to/federate-cloud-workloads.md#exchange-an-external-jwt) at the token endpoint.

Mixed methods, invalid credentials, or an inactive client can produce `invalid_client`. If an `Authorization` header fails authentication, expect `401` with `WWW-Authenticate: Basic realm="persica"`. Otherwise the usual status for a protocol denial is `400`. JSON errors have a single field such as `{"error":"invalid_grant"}`. A client over its issuance quota receives `429` with `Retry-After`.

### Authorization Code and Refresh Grants

- **`authorization_code`.** Send the returned `code` and the original `code_verifier`. If you send `redirect_uri`, it must exactly match the one used for that request.
- **`refresh_token`.** Send the current `refresh_token`. Optional `scope` and `authorization_details` can narrow the permission. An excessive scope returns `invalid_scope` without rotation.

Each successful refresh replaces the refresh token. The family has a fixed deadline based on the original grant and `refresh_token_lifetime_seconds`. **Serialize refresh requests for each grant.** Reuse of a spent refresh token or redeemed code can revoke the whole grant and return `400 invalid_grant`. See [Check, Refresh, and Revoke Tokens](../how-to/revoke-and-introspect-tokens.md).

### Client Credentials

Use `client_credentials` for [a service acting for itself](../how-to/configure-services-par-and-dpop.md). Authenticate as a confidential client and request API scopes. The grant rejects `openid`. It produces a tracked access token with no refresh token or ID token.

### Token Exchange and Delegation

Set `grant_type` to `urn:ietf:params:oauth:grant-type:token-exchange`. The caller needs a [delegation policy](configuration.md#delegation-policy). Send `subject_token` and `subject_token_type`. An optional `actor_token` also needs `actor_token_type`. Use full token type URNs.

- `urn:ietf:params:oauth:token-type:access_token` identifies an access token.
- `urn:ietf:params:oauth:token-type:id_token` identifies an ID token.
- `urn:ietf:params:oauth:token-type:jwt` identifies an external assertion.

Omit `requested_token_type` or request the access token URN for [delegated API access](../how-to/federate-cloud-workloads.md#delegate-a-request-through-a-gateway). The token preserves the subject in `sub` and records the actor in `act`. Policy limits the depth of nested actors. The permitted scope excludes `openid`. Narrowed authorization details must preserve the extension values. The result cannot outlive the subject or actor token.

For an [Identity Assertion JWT Authorization Grant](../how-to/authorize-mcp-agents.md) (ID-JAG), set `requested_token_type` to `urn:ietf:params:oauth:token-type:id-jag`. Supply the target authorization server in `audience` and its protected resource in `resource`. The target policy limits the client ID, resources, scopes, and lifetime. The result is a signed `oauth-id-jag+jwt` assertion for the next exchange.

### JWT Bearer Grant

Set `grant_type` to `urn:ietf:params:oauth:grant-type:jwt-bearer`. Send the signed `assertion`. A federated workload supplies its `client_id`. A confidential client authenticates separately.

An external JWT must satisfy the [trusted issuer policy](configuration.md#trusted-issuers) for keys, audience, subject, age, allowed grants, scopes, and replay. A client authentication assertion, access token, or proof is not a general workload assertion. The grant rejects `openid` and returns a tracked access token without a refresh token.

An ID-JAG assertion requires a confidential caller and a trusted issuer that permits `id_jag`. The only `aud` value must match the receiving server's issuer. The verifier accepts a string or a one-element array. The assertion's `client_id` must match the caller. The server consumes its `jti` once and limits access to the authorized resource. The actor chain carries over when present.

### Proof and Certificate Binding

A token can have one sender binding.

- **DPoP.** Send a fresh signed `DPoP` header when required by the client, authorization code, or bound refresh token. A missing or stale proof nonce can return `400` with `{"error":"use_dpop_nonce"}` and a `DPoP-Nonce` header. [Sign a new proof](../how-to/configure-services-par-and-dpop.md#answer-the-nonce-challenge) with that nonce. The nonce challenge leaves the code or refresh token available. A successful response can supply the next nonce.
- **Mutual TLS.** Use the same leaf certificate for issuance and refresh. The resource server must match its SHA-256 thumbprint to `cnf["x5t#S256"]`. See [Verify Certificate Binding](../how-to/federate-cloud-workloads.md#verify-certificate-binding).

### Token Response Fields

A successful request returns HTTP `200` and JSON. Token responses include `Cache-Control: no-store` and `Pragma: no-cache`. Optional fields depend on the grant and the requested permissions.

- `access_token` normally contains a signed `at+jwt`. For ID-JAG issuance, it carries the assertion instead. Check `issued_token_type` on exchange responses for the full type URN.
- `token_type` is `Bearer` for unbound or certificate-bound tokens, `DPoP` for proof-bound tokens, and `N_A` for ID-JAG assertions.
- `expires_in` is the remaining lifetime in seconds. `scope` lists the granted permissions separated by spaces. It can be absent when `authorization_details` alone describes the grant.
- `refresh_token` is a 43-character opaque value when the interactive grant permits refresh.
- `id_token` requires the effective `openid` scope. Check `iss`, `sub`, `aud`, `iat`, `exp`, `auth_time`, `acr`, `amr`, and `at_hash`. An initial exchange returns a requested `nonce`. Refresh omits it.

## Token Revocation Endpoint

`POST /oauth2/revoke` accepts `token` and optional `token_type_hint`. The server checks both access and refresh tokens. It ignores unrecognized hints. A missing `token` returns `400 invalid_request`.

A matching token can revoke the caller's entire grant. A token owned by another client leaves that grant unchanged and records `revocation_client_mismatch`. The endpoint returns the same empty `200` for accepted requests, including unknown, expired, and already revoked tokens. Confirm the result through [introspection](#token-introspection-endpoint).

## Token Introspection Endpoint

`POST /oauth2/introspect` requires [confidential client authentication](#client-authentication) and the `token` form field. The caller can inspect its own tokens and those with a matching `introspect_audiences` entry. Revocation and introspection responses use `Cache-Control: no-store`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`.

A valid request returns `200`. Inspect `active` before using any metadata.

- **`false`.** The exact body is `{"active":false}`. The token can be invalid, expired, revoked, rotated, unknown, or outside the caller's visibility.
- **`true`.** Both token kinds report `client_id`, `iss`, `sub`, `aud`, `iat`, and `exp`. Times use Unix seconds. Permissions appear in `scope`, `authorization_details`, or both. Interactive tokens include `auth_time`, `acr`, and `amr`.
- Active access tokens add `token_type` and `jti`. A delegated token can include `act`. A bound token can include `cnf` with `jkt` or `x5t#S256`. Check the [proof](../how-to/verify-dpop-requests.md) or certificate at the API before granting access.

## Revocation Latency Contract

After revocation commits, subsequent refresh, introspection, and UserInfo requests check the updated grant state. An offline verifier can continue to accept the signed access token until expiry. If that delay is unacceptable, [check the live grant](../how-to/revoke-and-introspect-tokens.md#introspect-a-token).

## OpenID Connect UserInfo Endpoint

`GET /oauth2/userinfo` and `POST /oauth2/userinfo` accept an interactive access token. Use `Authorization: Bearer` or `Authorization: DPoP` with one `DPoP` proof header. POST can also carry a bearer `access_token` in a form. Use only one method. Query tokens are unsupported.

- **`200`.** The JSON response includes `sub`. Check that it matches the ID token. With `profile`, the response can include `name` and `preferred_username`. With `email`, it can include `email` and `email_verified`. The server omits unavailable claims.
- **`400`.** Check for duplicate token delivery or an invalid request format.
- **`401`.** Check `WWW-Authenticate`. An expired or revoked token, a noninteractive grant, the wrong proof scheme, or a mismatched client certificate can produce `invalid_token`. A DPoP nonce challenge uses `use_dpop_nonce` with `DPoP-Nonce`. Use a fresh proof and the [resource server's nonce](../how-to/verify-dpop-requests.md#handle-the-api-nonce).
- **`403`.** The interactive token lacks `openid`.

UserInfo uses `Cache-Control: no-store`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`. A successful DPoP request can return the next nonce.

## RP-Initiated End-Session Endpoint

Use `GET /oauth2/session/end` with a query or POST a form to the same path. A verified `id_token_hint` can identify the session subject even if the ID token has expired. An access token cannot serve as a hint.

- With no live session, or with a hint matching the current subject, logout completes without a confirmation page.
- A live session without a matching hint requires confirmation. The form must match the logout cookie.
- A malformed hint, conflicting `client_id`, invalid confirmation, or unregistered `post_logout_redirect_uri` returns `400` without `Location`.

Completed logout clears the session with `Max-Age=0`. The server displays a signed-out page or returns `303` to the registered logout address, appending `state` when supplied. [Token revocation](#token-revocation-endpoint) is a separate operation.

## TOTP Enrollment Endpoints

Use a live browser session. For an enrollment walkthrough, see [Configure Passkeys and TOTP](../how-to/configure-passkeys-and-totp.md).

1. `GET /oauth2/totp/enroll` returns a form or, with `Accept: application/json`, the fields `subject` and `csrf_token`. It sets the CSRF cookie and `X-CSRF-Token`.
2. `POST /oauth2/totp/enroll/begin` accepts `algorithm` as `SHA1` (default) or `SHA256`. The response includes `challenge_id`, `algorithm`, `secret_base32`, and `otpauth_uri`.
3. `POST /oauth2/totp/enroll/confirm` consumes the single-use `challenge_id` and checks the six-digit `code`. Success returns eight recovery codes once. JSON uses `enrolled` and `recovery_codes`. A bad challenge or code returns `400`.

Both POST operations accept a form with `csrf` or JSON with `X-CSRF-Token`. The token must match the CSRF cookie. A missing session returns `401`. A failed CSRF check returns `403`. Protect the setup secret and recovery codes.

## WebAuthn Passkey Ceremony Endpoints

Enable [WebAuthn](configuration.md#webauthn-passkeys) to serve these paths and their script. Otherwise they return `404`. The paths below start at `/oauth2/webauthn`. Each ceremony uses a single-use challenge.

### Passkey Sign-In

1. `GET /authenticate?handle=…` loads the standalone sign-in page. The main sign-in form can also start the ceremony.
2. `POST /authenticate/options` takes a JSON `handle` matching the correlator cookie. It returns `challenge_id`, `challenge`, `rp_id`, and `user_verification`. Verification is `required` for `urn:carozo:acr:2` and `preferred` otherwise.
3. `POST /authenticate/finish` takes JSON with `challenge_id`, `credential_id`, `authenticator_data`, `client_data_json`, and `signature` in base64url. If supplied, `handle` must match the cookie.

After sign-in, the browser receives session and correlator cookies. The `200` JSON response supplies `ok`, `handle`, `client`, `scopes`, `subject`, `consent_action`, `consent_url`, and an optional `authorization_details_summary`. The script opens `/oauth2/authorize/consent`.

If a verified assertion falls below the requested strength, `200` can instead carry `redirect_to` with `unmet_authentication_requirements` and no new session. An authentication refusal returns `401 access_denied`. A lockout returns `429` with `Retry-After`.

### Passkey Enrollment

1. `GET /enroll` requires a session and sets the CSRF cookie and `X-CSRF-Token`. Request JSON to receive `subject` and `csrf_token`.
2. `POST /enroll/options` requires the session and matching `X-CSRF-Token`. It needs no body. The creation options include `challenge_id`, `challenge`, `rp`, `user`, `pubKeyCredParams`, `authenticatorSelection`, `attestation`, and `excludeCredentials`. The authenticator must support a resident credential and ES256 (`-7`) or Ed25519 (`-8`). Attestation is `none`.
3. `POST /enroll/finish` requires the same session and CSRF header. Send JSON with `challenge_id`, `attestation_object`, `client_data_json`, and an optional `label`. Success returns `200` with `enrolled` and `credential_id`. Invalid input or a refused credential returns `400`.

## Cross-Origin Resource Sharing Rules

[Allowed browser origins](configuration.md#browser-origins) can read discovery, JWKS, token, revocation, and UserInfo responses. Other routes omit CORS headers. A single `Origin` header must match the configured scheme, host, and port. Responses on eligible routes vary by `Origin`. A match returns that origin in `Access-Control-Allow-Origin`. The server never enables credentialed CORS or wildcard origins.

Token and UserInfo responses can expose `DPoP-Nonce` and `WWW-Authenticate` to an allowed origin. **Persica does not accept CORS preflight.** `OPTIONS` returns `405`. A cross-origin browser request that sets `Authorization` or `DPoP` requires a [preflight](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS#preflighted_requests). Use a [server-side client](../how-to/connect-a-web-app.md) for those requests.

## Readiness and Liveness Endpoints

`GET /healthz` returns `200` with `{"status":"ok"}` while the process can respond. It checks neither signing nor storage.

`GET /readyz` returns `200` with `status` set to `ready` or `503` with `status` set to `unready`. The [local probe](cli.md#probe-the-local-server) uses the same endpoint. A ready PostgreSQL replica returns this JSON.

```json
{
  "status": "ready",
  "checks": {
    "signing": "ok",
    "store": "ok"
  }
}
```

In memory, the response omits `store`. With PostgreSQL, the replica has two seconds to check the writable primary, issuer, schema, and current publication. A failing check reads `unavailable`. When the primary is unreachable, `signing` reflects the last local snapshot. See [Diagnose a Failing Replica](failure-analysis.md).

## Runtime Connection and Memory Bounds

Check [connection and storage limits](runtime-limits.md) for timeouts, HTTP/2 settings, memory capacities, signing and password concurrency, and outbound caches.

## Isolated Administrative and Metrics Listener

Enable the [administrative listener](configuration.md#administrative-listener) to manage registrations, audit records, keys, and TLS certificates through the [administrative API](admin-api.md). All requests to this listener require the administrative bearer token.

### Optional Administrative gRPC Surface

Enable `admin.grpc_enabled` for [unary calls and gRPC health checks](admin-api.md#grpc-transport) on the same socket.

### Published Prometheus Metric Families

`GET /metrics` returns [Prometheus metrics](observability.md#prometheus-metrics) for this process. The [scrape example](../how-to/operate-admin-api-and-metrics.md#collect-prometheus-metrics) uses a separate token file.
