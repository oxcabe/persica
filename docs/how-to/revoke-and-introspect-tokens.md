# Revoke and Introspect Tokens

This guide shows how to provision confidential client secret verifiers, rotate refresh tokens, revoke active grants, introspect tokens, and plan for revocation latency guarantees. All commands run against `persica` over TLS 1.3 and HTTP/2 (`h2`).

## Revocation Latency Guarantees

The server issues signed RFC 9068 `at+jwt` access tokens (`ES256`, `Ed25519`, `ES384`, or `ML-DSA`) tracked by `jti` digest in server-side grant state. This design provides a two-tier revocation latency contract:

| Verification path | Observed revocation latency | Mechanism |
| --- | --- | --- |
| Refresh rotation (`POST /oauth2/token`) | Immediate after commit | The server checks grant revocation state inside the atomic rotation transaction before issuing replacement tokens. |
| Token introspection (`POST /oauth2/introspect`) | Immediate after commit | The server verifies the token signature and resolves its hash against active grant state on every request. |
| Offline JWKS verification (resource server local check) | Bounded by `access_token_lifetime_seconds` (or per-client override) | Offline verifiers do not query the authorization server and therefore accept a revoked JWT until its `exp` instant passes. |

Resource servers that require immediate revocation enforcement (such as administrative actions, billing mutations, or session termination) must call `POST /oauth2/introspect`. Resource servers that verify tokens offline against `/oauth2/jwks` must keep `policy.access_token_lifetime_seconds` or per-client `access_token_lifetime_seconds` at or below their acceptable revocation window.

## Provision Confidential Client Credentials

Confidential clients using shared secrets authenticate with HTTP `Authorization: Basic` (RFC 6749 section 2.3.1). Never store plaintext client secrets in configuration files. Instead, generate a 256-bit secret and write its canonical mode-`0600` SHA-256 verifier file with `persica keygen`:

```sh
persica keygen --kind token --out /run/secrets/api-client.sha256
```

Save the single-display `"token"` value from the JSON output on the confidential client host. Reference the verifier file in `[[clients]]` and list any resource audiences that the client is authorized to introspect:

```toml
[[clients]]
identifier = "api-gateway"
client_type = "web"
redirect_uris = ["https://gateway.example.test/callback"]
scopes = ["example:read"]
audience = ["https://api.example.test"]
secret_verifier = "/run/secrets/api-client.sha256"
introspect_audiences = ["https://api.example.test"]
```

Do not set `accept_fixture_secret = true` outside local development. Any non-fixture verifier file with group or world permission bits causes startup refusal naming the file and `chmod 600`.

## Rotate a Refresh Token

Every authorization-code exchange issues a 256-bit rotating refresh token unless `clients.issue_refresh_tokens = false` is set. Present the refresh token to `POST /oauth2/token` to obtain a fresh access token (with a new `jti`) and a replacement refresh token:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data 'grant_type=refresh_token&refresh_token=<refresh_token>&client_id=sample-app' \
  https://127.0.0.1:8080/oauth2/token
```

Confidential clients send HTTP Basic credentials (`-u '<client_id>:<client_secret>'`) or a `private_key_jwt` assertion instead of `client_id` in the form body. Presenting an already-rotated refresh token revokes the entire grant immediately and returns HTTP `400` with `{"error":"invalid_grant"}`.

## Revoke a Refresh or Access Token

A public or confidential client revokes a refresh token or an access token at `POST /oauth2/revoke` per RFC 7009. Revoking either token invalidates the entire owning grant immediately:

```sh
curl -fsS -i --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data 'client_id=sample-app&token=<refresh_or_access_token>' \
  https://127.0.0.1:8080/oauth2/revoke
```

This endpoint returns HTTP `200` with an empty body, `Cache-Control: no-store`, and `Pragma: no-cache` for valid, unknown, already-revoked, and cross-client tokens. Cross-client attempts do not revoke another client's grant and emit `revocation_client_mismatch` in the audit log.

## Introspect a Token

An authenticated confidential client or protected resource queries active token state at `POST /oauth2/introspect` per RFC 7662:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -u 'sample-confidential:sample-confidential-secret-for-development' \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data 'token=<access_or_refresh_token>' \
  https://127.0.0.1:8080/oauth2/introspect
```

Active tokens return HTTP `200` with `active: true` and RFC 7662 metadata (`scope`, `client_id`, `exp`, `iat`, `sub`, `aud`, `iss`, plus `token_type` and `jti` for access tokens). Revoked, rotated, expired, tampered, unknown, and unauthorized tokens all return `{"active":false}`.

Failed HTTP `Authorization` authentication returns HTTP `401` with `{"error":"invalid_client"}` and `WWW-Authenticate: Basic realm="persica"`. Unauthenticated requests, public clients, and failed `private_key_jwt` assertions without an `Authorization` header return HTTP `400` with `{"error":"invalid_client"}`.

## Observe Lifecycle Audit Events

Inspect the structured JSON output of `persica` or query `GET /admin/v1/audit` to verify lifecycle transitions:

- `refresh_token_rotated` and `token_issued`: Normal refresh rotation.
- `refresh_token_replayed` followed by `grant_revoked` (`reason = "refresh_token_replayed"`): Replay detection and automatic grant revocation.
- `code_replayed` followed by `grant_revoked` (`reason = "code_replayed"`): Authorization-code replay revocation.
- `token_revoked` followed by `grant_revoked` (`reason = "client_revocation"`): Client-initiated revocation.
- `revocation_client_mismatch`: Cross-client revocation attempt blocked without mutating the target grant.
- `token_introspected`: Confidential introspection decision recording `active` and `caller`.

## Verify and Roll Back Changes

Run the workspace verification gate from the repository root to execute the automated token-lifecycle, refresh-rotation, revocation, and introspection test suites:

```sh
cargo xtask gate
```

To roll back a confidential client secret or disable refresh tokens for an affected client:

1. Replace the mode-`0600` verifier file with the previous SHA-256 verifier, or set `issue_refresh_tokens = false` on the `[[clients]]` entry to stop new refresh families immediately.
2. Send `SIGTERM` to `persica` and restart the process so that it reloads the updated configuration and verifier files.
3. Verify readiness at `GET /readyz` and confirm discovery metadata at `GET /.well-known/oauth-authorization-server` over TLS 1.3 and HTTP/2.
