# Configuring Service Accounts, Pushed Authorization Requests, and DPoP

This guide shows operators and resource-server integrators how to configure, operate, observe, and roll back OAuth 2.1 `client_credentials` service accounts, `private_key_jwt` client authentication, Pushed Authorization Requests (PAR), and Demonstrating Proof-of-Possession (DPoP) sender-constrained tokens in `persica`. Use these procedures when backend services must authenticate without shared secrets, when clients must push authorization requests over a back channel, or when resource servers must verify DPoP-bound access tokens.

## Choosing Which Capability to Enable

Use the following table to pick the capabilities that match your goal and jump directly to the relevant section:

| Operational goal | Capability to enable | Guide section |
| --- | --- | --- |
| Service-to-service access without static shared secrets | `client_credentials` with `private_key_jwt` | [Registering Service Accounts with Private Key JWT](#registering-service-accounts-with-private-key-jwt) |
| Keeping authorization parameters out of browser URLs and logs | Pushed Authorization Requests (PAR) | [Configuring Pushed Authorization Requests and Multi-Replica DPoP Nonce Rotation](#configuring-pushed-authorization-requests-and-multi-replica-dpop-nonce-rotation) |
| Binding tokens to a client key so stolen tokens cannot be replayed | Demonstrating Proof-of-Possession (DPoP) | [Configuring Pushed Authorization Requests and Multi-Replica DPoP Nonce Rotation](#configuring-pushed-authorization-requests-and-multi-replica-dpop-nonce-rotation) and [Verifying DPoP-Bound Tokens in Resource Servers](#verifying-dpop-bound-tokens-in-resource-servers) |

## Prerequisites and Security Model

Before you register service accounts or enable PAR and DPoP enforcement, verify that the following prerequisites exist:

- A TLS 1.3 and HTTP/2 (`h2`) public listener configured under `[server]` and `[tls]` with an explicit `server.issuer` identifier.
- An isolated `[admin]` TLS 1.3 and HTTP/2 listener with a mode-`0600` Bearer token verifier (`admin.token_verifier`) if operators need to register service accounts live, rotate client JWK sets, query audit events, or scrape Prometheus metrics.
- An optional PostgreSQL 18 database initialized with `persica migrate` when client registrations, service-account grants, pushed requests, and single-use `jti` replay tracking must persist across restarts or stateless replicas. See [Deploying with PostgreSQL Persistence](deploy-with-postgresql.md) for database setup commands.
- One shared mode-`0600` `[dpop].nonce_secret` key file distributed across every replica in a multi-replica PostgreSQL 18 deployment so that stateless `DPoP-Nonce` challenges verify identically across all nodes.

The following security controls govern this operational surface (see [System Architecture](../architecture/architecture.md) and [HTTP Endpoints Reference](../reference/http-endpoints.md)):

- **Zero-shared-secret client authentication (`private_key_jwt`):** Confidential clients sign short-lived assertions verified against a registered public JWK Set (`1` to `8` keys) with strict RFC 10070 issuer-only `aud` enforcement. The server refuses `client_secret_post` and combined authentication methods.
- **Tracked `client_credentials` service grants:** Service accounts receive short-lived `at+jwt` access tokens persisted as revocable grants with `sub` equal to `client_id`. Service tokens forbid `openid`, omit refresh and ID tokens, and fail closed at `/oauth2/userinfo`.
- **Single-use Pushed Authorization Requests (RFC 9126):** `POST /oauth2/par` validates parameters over a back channel and stores only a domain-separated SHA-256 digest of the minted `request_uri`. `GET /oauth2/authorize` consumes each handle atomically once for that `client_id` and rejects extra query parameters.
- **Sender-constrained DPoP proofs (RFC 9449):** Clients bind authorization codes, access tokens (`cnf.jkt`), and public-client refresh tokens to asymmetric proof keys. Stateless time-bucketed HMAC-SHA256 `DPoP-Nonce` headers protect both authorization-server and resource-server surfaces with zero database writes.

## Registering Service Accounts with Private Key JWT

Backend service accounts authenticate with asymmetric `ES256`, `Ed25519`, `ES384`, or `ML-DSA` key pairs and never share private keys or symmetric secrets with `persica`.

### Generating a Client Key Pair and Public JWKS

Generate the signing key pair on the backend service host, store the private key at mode `0600`, and export only the public JWK Set (`{"keys":[...]}`) for `persica`. Every client JWK Set must satisfy the following constraints:

- The JSON document must be `49,152` bytes or smaller, carry zero duplicate JSON keys at any depth, and contain only the top-level `"keys"` array.
- The `"keys"` array must contain between `1` and `8` valid `ES256` (`P-256`), `ES384` (`P-384`), `Ed25519` (`OKP`), or RFC 9964 `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` (`AKP`) public keys.
- Every key must carry a unique `kid` (`1` to `64` ASCII bytes from `A` to `Z`, `a` to `z`, `0` to `9`, `.`, `_`, and `-`). Every key must omit all private and symmetric members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`, and `priv`) and permit only `"verify"` if `key_ops` is present.
- Every coordinate or public key member (`x`, `y`, or `pub`) must use canonical unpadded base64url encoding of valid public key material.

Run the following commands to generate an `ES256` P-256 key pair and render its public JWK Set JSON:

```sh
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out billing-svc-2026-q3.pem
openssl pkey -in billing-svc-2026-q3.pem -pubout -outform DER -out billing-svc-2026-q3.pub.der

python3 - <<'PY' > billing-svc.jwks.json
import base64, json
from pathlib import Path

der = Path("billing-svc-2026-q3.pub.der").read_bytes()
# SubjectPublicKeyInfo for P-256 ends with the 65-byte uncompressed SEC1 point (0x04 || x || y).
point = der[-65:]
assert point[0] == 0x04
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")
jwks = {
    "keys": [{
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": "billing-2026-q3",
        "x": b64(point[1:33]),
        "y": b64(point[33:65]),
    }]
}
print(json.dumps(jwks, separators=(",", ":")))
PY
rm -f billing-svc-2026-q3.pub.der
```

For an `Ed25519` service account, generate the private key with `openssl genpkey -algorithm ED25519 -out billing-svc-ed25519.pem`, extract the trailing 32-byte public key from its DER `SubjectPublicKeyInfo`, and emit an `OKP` JWK without a `y` member:

```json
{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"Ed25519","use":"sig","kid":"billing-ed-2026-q3","x":"<43-char-base64url-x>"}]}
```

Keep `billing-svc-2026-q3.pem` exclusively on the backend service host. Never copy private keys to `persica`.

### Registering a Service Account in Static TOML Configuration

Review [config/services-dpop.example.toml](../../config/services-dpop.example.toml) for a complete local configuration file. Add a `[[clients]]` entry that selects `grant_types = ["client_credentials"]`, points `jwks_file` at the public JWKS JSON file, and omits `redirect_uris`:

```toml
[[clients]]
identifier = "billing-svc"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["billing:read", "billing:write"]
audience = ["https://billing.example.test"]
jwks_file = "/etc/persica/clients/billing-svc.jwks.json"
dpop_bound_access_tokens = true
introspect_audiences = ["https://billing.example.test"]
```

The following rules apply to static `[[clients]]` service-account entries:

- `redirect_uris` is required only when `"authorization_code"` appears in `grant_types`. Omit `redirect_uris` for pure `client_credentials` service accounts.
- `jwks_file` and `secret_verifier` are mutually exclusive. Startup fails if a client configures both fields or enables `"client_credentials"` without confidential authentication.
- `dpop_bound_access_tokens = true` requires a valid `DPoP` proof header on every `/oauth2/token` request for this client.
- `introspect_audiences` is optional and authorizes this confidential client to call `POST /oauth2/introspect` for tokens targeting those audiences.

Start `persica` with the configuration file:

```sh
cargo run -p persica-server --locked -- serve --config config/services-dpop.example.toml
```

Consult [Configuration Reference](../reference/configuration.md) for every configuration constraint and startup refusal.

### Registering a Service Account Through the Administrative API

To register a service account without restarting `persica`, send a `POST /admin/v1/clients` request to the isolated `[admin]` TLS 1.3 and HTTP/2 listener with the inline public `jwks` object:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <admin-token>' \
  -H 'content-type: application/json' \
  -X POST \
  -d '{
    "identifier": "billing-svc",
    "client_type": "web",
    "grant_types": ["client_credentials"],
    "scopes": ["billing:read", "billing:write"],
    "audience": ["https://billing.example.test"],
    "dpop_bound_access_tokens": true,
    "introspect_audiences": ["https://billing.example.test"],
    "jwks": {
      "keys": [{
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": "billing-2026-q3",
        "x": "<43-char-base64url-x>",
        "y": "<43-char-base64url-y>"
      }]
    }
  }' \
  https://localhost:8443/admin/v1/clients
```

On success, the server returns HTTP `201 Created` with the non-secret client view (`"auth_method":"private_key_jwt"`, `"confidential":true`, and `"issue_refresh_tokens":false`) and records an `admin_client_registered` audit event. Duplicate client identifiers return HTTP `409 Conflict` (`{"error":"already_exists"}`), and unknown JSON fields return HTTP `400 Bad Request` (`{"error":"invalid_request"}`).

### Obtaining a Service Access Token with RFC 10070 Enforcement

Build a compact JWS client assertion signed by the registered private key of the service using the following header and claim contract:

- **Protected header:** Set `"alg"` to `"ES256"`, `"Ed25519"`, `"ES384"`, `"ML-DSA-44"`, `"ML-DSA-65"`, or `"ML-DSA-87"`, `"typ"` to `"client-authentication+jwt"` per RFC 10070 section 4, and `"kid"` to the registered key identifier. The server also accepts `"JWT"` or an omitted `typ`. It rejects cross-purpose types (`at+jwt`, `dpop+jwt`) and forbidden headers (`jwk`, `jku`, `x5u`, `x5c`, `crit`, and `b64`).
- **Claims:** Set `"iss"` and `"sub"` to the exact registered `client_id` (`"billing-svc"`), and set `"aud"` to the exact `server.issuer` (`"https://localhost:8080"`). Set `"jti"` to a fresh unique printable ASCII token (`1` to `128` bytes), with `"exp"` at most 300 seconds after `"iat"` and at most 300 seconds in the future.

> **Important:** `persica` enforces RFC 10070 strictly on `/oauth2/token`, `/oauth2/par`, `/oauth2/revoke`, and `/oauth2/introspect`. Endpoint URLs in `"aud"`, multi-element `"aud"` arrays, replayed `"jti"` values, lifetimes exceeding 300 seconds, and the `openid` scope all fail closed.

Submit the form-encoded token request to `POST /oauth2/token`:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'content-type: application/x-www-form-urlencoded' \
  -H "dpop: <dpop-proof-for-post-oauth2-token>" \
  --data-urlencode 'grant_type=client_credentials' \
  --data-urlencode 'scope=billing:read' \
  --data-urlencode 'client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer' \
  --data-urlencode "client_assertion=<compact-client-assertion-jwt>" \
  https://localhost:8080/oauth2/token
```

When `[dpop].require_nonce` is `true`, the first unchallenged DPoP request returns HTTP `400 Bad Request` with `{"error":"use_dpop_nonce"}` and a `DPoP-Nonce` header. Mint a new `client_assertion` with a fresh `jti` and a new `DPoP` proof carrying that `nonce` claim and a fresh `jti`, then retry `POST /oauth2/token`. A successful response returns HTTP `200 OK` with `"token_type":"DPoP"` (or `"Bearer"` when unbound), the signed `at+jwt` access token, `"expires_in"`, `"scope"`, and a proactive `DPoP-Nonce` header.

## Rotating Client JWK Sets Without Downtime

The isolated administrative route `PUT /admin/v1/clients/{client_id}/jwks` replaces the registered public JWK Set of a `private_key_jwt` client atomically without restarting `persica`. Complete these three steps to rotate a client signing key with zero failed requests:

1. **Stage both the retiring key and the new key.** Generate a replacement `ES256`, `Ed25519`, `ES384`, or `ML-DSA` key pair on the service host with a new unique `kid` (`billing-2026-q4`). Publish both public keys (`1` to `8` keys total) to `PUT /admin/v1/clients/billing-svc/jwks`:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <admin-token>' \
  -H 'content-type: application/json' \
  -X PUT \
  -d '{
    "keys": [
      {
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": "billing-2026-q3",
        "x": "<old-43-char-x>",
        "y": "<old-43-char-y>"
      },
      {
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": "billing-2026-q4",
        "x": "<new-43-char-x>",
        "y": "<new-43-char-y>"
      }
    ]
  }' \
  https://localhost:8443/admin/v1/clients/billing-svc/jwks
```

Verify that the response returns HTTP `200 OK` with both `kid` entries inside `jwks.keys`. If the client uses `none` or `client_secret_basic`, then the server refuses this route with HTTP `409 Conflict` (`{"error":"not_private_key_jwt"}`).

2. **Switch the backend service to sign with the new key.** Deploy the `billing-2026-q4` private key to every replica of the backend service so that all new `client_assertion` headers carry `"kid":"billing-2026-q4"`. Wait until every service replica uses the new key and any in-flight assertions signed by `billing-2026-q3` expire (at most 300 seconds).

3. **Remove the retired key.** Send a second `PUT /admin/v1/clients/billing-svc/jwks` request containing only `billing-2026-q4`:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <admin-token>' \
  -H 'content-type: application/json' \
  -X PUT \
  -d '{
    "keys": [
      {
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": "billing-2026-q4",
        "x": "<new-43-char-x>",
        "y": "<new-43-char-y>"
      }
    ]
  }' \
  https://localhost:8443/admin/v1/clients/billing-svc/jwks
```

Confirm that both key updates appear in the immutable audit log:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <admin-token>' \
  'https://localhost:8443/admin/v1/audit?event=admin_client_jwks_updated&limit=10'
```

If you also maintain a static TOML `jwks_file` on disk for disaster recovery or configuration management, then update that file with the new public JWKS after step 3 completes.

## Configuring Pushed Authorization Requests and Multi-Replica DPoP Nonce Rotation

Configure PAR lifetime and enforcement under `[policy]`, per-client PAR and DPoP mandates under `[[clients]]`, and stateless HMAC-SHA256 `DPoP-Nonce` rotation under `[dpop]`.

### Provisioning a Shared Mode-0600 DPoP Nonce Secret

When `[dpop].nonce_secret` is omitted, `persica` generates an ephemeral 256-bit key from operating system entropy at startup. Multi-replica PostgreSQL 18 deployments must distribute one shared mode-`0600` nonce secret file across all replicas so that every replica accepts nonces minted by peer replicas.

Generate a canonical 43-character unpadded base64url 32-byte key file with mode `0600`:

```sh
persica keygen --kind dpop --out /etc/persica/dpop-nonce.key
```

For local development only, you can point `[dpop].nonce_secret` at `fixtures/credentials/dpop-nonce.key` and set `accept_fixture_nonce_secret = true`. Production deployments must never set `accept_fixture_nonce_secret = true`.

### Configuring Policy, DPoP, and Client Settings

Add the `[policy]`, `[dpop]`, and high-assurance `[[clients]]` settings to your deployment TOML file:

```toml
[policy]
access_token_lifetime_seconds = 900
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300
par_request_lifetime_seconds = 60
require_pushed_authorization_requests = true

[dpop]
require_nonce = true
nonce_lifetime_seconds = 120
nonce_secret = "/etc/persica/dpop-nonce.key"
accept_fixture_nonce_secret = false

[[clients]]
identifier = "high-assurance-web"
client_type = "web"
grant_types = ["authorization_code", "refresh_token"]
redirect_uris = ["https://app.example.test/callback"]
scopes = ["openid", "profile", "example:read"]
audience = ["https://api.example.test"]
jwks_file = "/etc/persica/clients/high-assurance-web.jwks.json"
require_pushed_authorization_requests = true
dpop_bound_access_tokens = true
```

By default, `par_request_lifetime_seconds` is `60`, `dpop.require_nonce` is `true`, and `dpop.nonce_lifetime_seconds` is `120` (split into sliding HMAC time buckets that accept the current and previous buckets). Consult [Configuration Reference](../reference/configuration.md) for every field range, default, and startup refusal.

### Completing the PAR and DPoP Authorization Flow

The following sequence shows how a confidential client pushes an authorization request, answers a `DPoP-Nonce` challenge, and exchanges the authorization code using `private_key_jwt` and a bound DPoP proof:

```mermaid
sequenceDiagram
    participant Client
    participant Browser
    participant Server as persica
    Client->>Server: POST /oauth2/par (private_key_jwt + DPoP proof)
    Server-->>Client: 400 use_dpop_nonce + DPoP-Nonce header
    Client->>Server: POST /oauth2/par (fresh jti + DPoP proof with nonce)
    Server-->>Client: 201 Created (request_uri + proactive DPoP-Nonce)
    Client->>Browser: Redirect to GET /oauth2/authorize (client_id + request_uri)
    Browser->>Server: Authenticate and approve consent
    Server-->>Browser: 303 See Other to redirect_uri (code + state + iss)
    Client->>Server: POST /oauth2/token (code + PKCE + private_key_jwt + DPoP)
    Server-->>Client: 200 OK (token_type DPoP + cnf.jkt token + DPoP-Nonce)
```

High-assurance interactive clients execute these three steps:

1. **Push the authorization request (`POST /oauth2/par`).** Authenticate the client (`private_key_jwt` with RFC 10070 issuer-only `aud`, `client_secret_basic`, or public `client_id`) and submit the PKCE `S256` authorization parameters. Bind the future authorization code to the client DPoP key by sending `dpop_jkt`, a `DPoP` proof header (`htm: "POST"`, `htu: "<issuer>/oauth2/par"`), or both (mismatched values return `400 invalid_dpop_proof`). If the server returns `400 use_dpop_nonce` with a `DPoP-Nonce` header, then retry with a fresh proof carrying that nonce. On success, `POST /oauth2/par` returns HTTP `201 Created`:

```json
{"request_uri":"urn:ietf:params:oauth:request_uri:<43-char-base64url>","expires_in":60}
```

When a `DPoP` proof accompanies the PAR push, the `201 Created` response includes a proactive `DPoP-Nonce` header that the client can reuse on `POST /oauth2/token`.

2. **Redirect the browser to `GET /oauth2/authorize`.** Pass only `client_id` and `request_uri` in the query string:

```text
https://localhost:8080/oauth2/authorize?client_id=high-assurance-web&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3A<handle>
```

Any additional query parameter alongside `request_uri` returns `400 invalid_request`. The server consumes the handle atomically once via `DELETE ... RETURNING` bound to `client_id`, re-validates current client policy, and starts the interactive sign-in and consent ceremony.

3. **Exchange the authorization code with DPoP (`POST /oauth2/token`).** Submit `grant_type=authorization_code`, `code`, `redirect_uri`, `code_verifier`, client authentication, and a `DPoP` header signed by the exact proof key bound at PAR (`htm: "POST"`, `htu: "<issuer>/oauth2/token"`, and the latest `DPoP-Nonce`). Because `persica` verifies the DPoP proof before redeeming the code, a `400 use_dpop_nonce` challenge never consumes the authorization code. On HTTP `200 OK`, the response emits `"token_type":"DPoP"`, an `at+jwt` access token carrying `"cnf":{"jkt":"<thumbprint>"}`, and a proactive `DPoP-Nonce` header.

On `grant_type=refresh_token`, public clients must keep signing proofs with the same DPoP key bound to the grant, whereas confidential clients can rotate to a new DPoP key (RFC 9449 section 5). For browser clients listed in `[cors].origins`, `persica` emits `Access-Control-Expose-Headers: DPoP-Nonce, WWW-Authenticate` on `/oauth2/token` and `/oauth2/userinfo` while returning HTTP `405` on `OPTIONS` requests.

## Verifying DPoP-Bound Tokens in Resource Servers

Protected resource servers accepting DPoP-bound access tokens issued by `persica` must enforce RFC 9449 sections 6 through 9 before granting access to any API operation.

### Resource-Server Verification Checklist

Execute every check in order and fail closed on any mismatch:

1. **Parse headers and reject scheme downgrades:**
   - Read the `Authorization` header and accept `Authorization: DPoP <access_token>`. Never accept access tokens in URL query parameters.
   - Require exactly one ASCII `DPoP` HTTP header on every `Authorization: DPoP` request. Reject missing or duplicate `DPoP` headers with HTTP `401 Unauthorized` and `WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87"`.
   - Reject `Authorization: Bearer <token>` if the verified token contains `cnf.jkt` (RFC 9449 section 7.2) with HTTP `401 Unauthorized` and `WWW-Authenticate: DPoP error="invalid_token", algs="ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87"`.
   - Reject `Authorization: DPoP <token>` if the verified token omits `cnf.jkt`.

2. **Verify the access token and subject semantics:**
   - **Offline verification:** Fetch and cache `/oauth2/jwks` from `persica`, then validate signature (`ES256`, `Ed25519`, `ES384`, or `ML-DSA`), `typ == "at+jwt"`, `iss`, `exp`, expected resource `aud`, required `scope`, and `cnf.jkt`.
   - **Online revocation check:** For high-sensitivity routes requiring immediate revocation awareness, authenticate as a confidential client registered with `introspect_audiences` and call `POST /oauth2/introspect`. Confirm `"active": true`, `"token_type": "DPoP"`, and `"cnf"."jkt"`. See [Revoke and Introspect Tokens](revoke-and-introspect-tokens.md) for introspection commands.
   - **Distinguish service accounts from interactive principals (RFC 9700 section 4.15.1):** A `client_credentials` access token sets `sub` equal to `client_id` and never includes `openid`. Inspect both `client_id` and `sub` alongside `scope` so that a service-account identifier is never confused with a human principal subject.

3. **Verify the `dpop+jwt` proof and replay state:**
   - Verify protected header `typ == "dpop+jwt"`, `alg` in `ES256`, `Ed25519`, `ES384`, `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` (legacy `EdDSA` is accepted on verification), absence of forbidden headers (`jku`, `x5u`, `x5c`, `crit`, and `b64`), and a valid embedded public `jwk` with zero private members.
   - Verify the JWS signature over the raw `<header>.<payload>` octets using that embedded public key.
   - Verify `htm` equals the uppercase HTTP request method (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, or `HEAD`), and verify `htu` matches the RFC 3986 normalized target endpoint URI with no query string (`?`) or fragment (`#`).
   - Verify `iat` lies inside the bounded freshness window (`now - max(nonce_lifetime, 60s)` through `now + 60s`).
   - Verify `ath` equals canonical unpadded base64url `SHA-256(ASCII(access_token))` in constant time, and verify that the RFC 7638 SHA-256 thumbprint (`jkt`) of the embedded `jwk` equals `cnf.jkt`.
   - Record `(jkt, jti)` in an atomic single-use replay store shared across all resource-server instances for at least `max(nonce_lifetime, 60s)`.
   - Maintain a separate resource-server `DPoP-Nonce` surface that never shares authorization-server nonces, and return a proactive `DPoP-Nonce` header on `200 OK` responses.

### Rust Integration Example Using `carozo` Witnesses

Resource servers written in Rust can reuse `carozo::VerifiedAccessToken` and `carozo::VerifiedDpopProof` directly so that signature, header, URI normalization, `ath`, thumbprint, and stateless nonce checks share one audited implementation:

```rust
use carozo::{
    DpopHttpMethod, DpopNonce, DpopNonceKey, DpopNonceSurface, DpopVerificationError, Issuer,
    Lifetime, PublicKeySet, ReplayJtiHash, Timestamp, VerifiedAccessToken, VerifiedDpopProof,
    mint_dpop_nonce, nonce_bucket_seconds,
};

pub enum ResourceAuthError {
    InvalidToken,
    InvalidDpopProof,
    InsufficientScope,
    UseDpopNonce(DpopNonce),
}

#[allow(clippy::too_many_arguments)]
pub fn verify_dpop_api_request(
    access_token: &str,
    dpop_proof_header: &str,
    method: DpopHttpMethod,
    endpoint_uri: &str,
    expected_audience: &str,
    required_scope: &str,
    issuer: &Issuer,
    server_jwks: &PublicKeySet,
    rs_nonce_key: &DpopNonceKey,
    require_nonce: bool,
    nonce_lifetime: Lifetime,
    now: Timestamp,
    consume_jti: impl FnOnce(ReplayJtiHash) -> bool,
) -> Result<(VerifiedAccessToken, VerifiedDpopProof, DpopNonce), ResourceAuthError> {
    let token = VerifiedAccessToken::verify(access_token, issuer, server_jwks, now)
        .map_err(|_| ResourceAuthError::InvalidToken)?;

    if !token.audience().entries().any(|aud| aud == expected_audience) {
        return Err(ResourceAuthError::InvalidToken);
    }

    let Some(expected_jkt) = token.cnf_jkt() else {
        // Refuse unbound Bearer tokens presented under the DPoP scheme.
        return Err(ResourceAuthError::InvalidToken);
    };

    let proof = match VerifiedDpopProof::verify_for_resource(
        dpop_proof_header,
        method,
        endpoint_uri,
        access_token,
        expected_jkt,
        issuer,
        rs_nonce_key,
        require_nonce,
        nonce_lifetime,
        now,
    ) {
        Ok(verified) => verified,
        Err(DpopVerificationError::UseDpopNonce) => {
            let fresh = mint_dpop_nonce(
                rs_nonce_key,
                issuer,
                DpopNonceSurface::ResourceServer,
                now,
                nonce_bucket_seconds(nonce_lifetime),
            );
            return Err(ResourceAuthError::UseDpopNonce(fresh));
        }
        Err(_) => return Err(ResourceAuthError::InvalidDpopProof),
    };

    let jti_hash = ReplayJtiHash::for_dpop_proof(proof.jkt(), proof.jti());
    if !consume_jti(jti_hash) {
        return Err(ResourceAuthError::InvalidDpopProof);
    }

    if !token.scope().contains(required_scope) {
        return Err(ResourceAuthError::InsufficientScope);
    }

    let proactive_nonce = mint_dpop_nonce(
        rs_nonce_key,
        issuer,
        DpopNonceSurface::ResourceServer,
        now,
        nonce_bucket_seconds(nonce_lifetime),
    );
    Ok((token, proof, proactive_nonce))
}
```

### Resource-Server `WWW-Authenticate: DPoP` Error Challenges

Map verification failures to the exact HTTP status codes and `WWW-Authenticate` headers defined in RFC 9449 sections 7.1, 7.2, and 9 (matching `persica` behavior on `/oauth2/userinfo`):

| Failure condition | HTTP status | Response headers |
| --- | --- | --- |
| Expired, revoked, wrong-audience, or Bearer-downgraded DPoP token | `401 Unauthorized` | `WWW-Authenticate: DPoP error="invalid_token", algs="ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87"` |
| Missing, duplicate, malformed, replayed, or mismatched `DPoP` proof (`htm`, `htu`, `ath`, `jkt`, or signature) | `401 Unauthorized` | `WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87"` |
| Missing, expired, or wrong-surface `DPoP-Nonce` claim | `401 Unauthorized` | `WWW-Authenticate: DPoP error="use_dpop_nonce", algs="ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87"` and `DPoP-Nonce: <34-char-nonce>` |
| Malformed request or dual token presentation | `400 Bad Request` | `WWW-Authenticate: DPoP error="invalid_request", algs="ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87"` |
| Valid bound token lacking required scope | `403 Forbidden` | `WWW-Authenticate: DPoP error="insufficient_scope", scope="<scope>", algs="ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87"` |

## Observing Health, Audit Events, and Metrics

Verify service-account, PAR, and DPoP operation through discovery metadata, structured audit queries, Prometheus metrics, `cargo nextest run -p persica-server --test e2e_services_dpop --locked`, and `cargo xtask verify-postgres`.

### Checking Discovery Metadata and Health

Confirm that `/readyz` returns HTTP `200 OK` and that `/.well-known/openid-configuration` publishes `"client_credentials"`, `"private_key_jwt"`, `pushed_authorization_request_endpoint`, `require_pushed_authorization_requests`, `dpop_signing_alg_values_supported`, and the `*_auth_signing_alg_values_supported` arrays (`["ES256","Ed25519","ES384","ML-DSA-44","ML-DSA-65","ML-DSA-87"]`):

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://localhost:8080/readyz

curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://localhost:8080/.well-known/openid-configuration
```

### Querying Security Audit Events

`persica` records closed-vocabulary JSON security events without raw assertions, proof JWTs, handles, or `jti` values. Query `GET /admin/v1/audit` filtered by `event`:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <admin-token>' \
  'https://localhost:8443/admin/v1/audit?event=client_assertion_replayed&limit=50'
```

Relevant event names are `client_credentials_issued`, `client_assertion_replayed`, `admin_client_jwks_updated`, `par_request_pushed`, `par_request_consumed`, `par_request_refused`, `dpop_proof_rejected`, `dpop_proof_replayed`, and `dpop_nonce_required`. See [Domain Model](../architecture/domain-model.md) for the complete audit event catalog and field schema.

### Scraping Prometheus Metrics

Scrape `GET /metrics` on the isolated `[admin]` listener to monitor request volume, latency, and security event rates. See [Operate the Administrative API and Prometheus Metrics](operate-admin-api-and-metrics.md) for full scrape configuration:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <admin-token>' \
  https://localhost:8443/metrics | grep -E 'route="(par|admin_client_jwks)"|persica_audit_events_total\{event="(client_credentials_issued|client_assertion_replayed|admin_client_jwks_updated|par_request_|dpop_)'
```

Watch the following key series:

- `persica_http_requests_total{surface="public",route="par",status_class="2xx"}` and `4xx` for PAR push success and refusal rates.
- `persica_http_requests_total{surface="admin",route="admin_client_jwks",status_class="2xx"}` for live client JWK rotations.
- `persica_tokens_issued_total{kind="access"}`, which counts both interactive and `client_credentials` access tokens.
- `persica_audit_events_total{event="client_assertion_replayed"}`, `persica_audit_events_total{event="dpop_proof_replayed"}`, and `persica_audit_events_total{event="dpop_proof_rejected"}` for replay or proof-forgery alerting.

Consult [HTTP Endpoints Reference](../reference/http-endpoints.md) for complete wire contracts and status codes.

## Reversing Configuration and Rolling Back Migration 0006

Choose the narrowest reversal step that restores service safely.

### Reverting a Rotated Client JWK Set

If a backend service fails to authenticate after removing a retiring key in step 3 of rotation, then immediately restore both keys through `PUT /admin/v1/clients/{client_id}/jwks` with the previous public JWK Set JSON. The update takes effect immediately across all PostgreSQL-backed replicas without restarting `persica`.

### Disabling PAR, DPoP Binding, or Nonce Enforcement Without Schema Changes

To relax policy enforcement while keeping database state intact:

1. Edit your TOML configuration file to set `policy.require_pushed_authorization_requests = false`, set per-client `require_pushed_authorization_requests = false` or `dpop_bound_access_tokens = false`, or set `dpop.require_nonce = false`.
2. Restart `persica serve --config <path>`.
3. Probe `GET /readyz` over TLS 1.3 and verify that the server returns HTTP `200` with `{"status":"ready","checks":{"signing":"ok","store":"ok"}}`.

### Optional Advanced Rollback: Reversing PostgreSQL Migration 0006

Most operators relax policy flags in configuration or restore a pre-migration backup and skip this section. Use this optional advanced rollback procedure only if you must reverse migration `0006` in place before downgrading to an earlier `persica` release without service accounts, PAR, and DPoP.

Rolling back migration `0006` permanently removes all `private_key_jwt` client registrations, `client_credentials` grants, pending `par_request` handles, `replay_jti` entries, and `dpop_jkt` bindings. Always restore from a pre-migration `pg_dump` backup when available, following [Backing Up and Restoring PostgreSQL State](backup-and-restore.md). To reverse migration `0006` in place, complete these steps:

1. Stop every `persica` replica cleanly with `SIGINT` or `SIGTERM` so that no active transactions access migration `0006` tables or columns.
2. Create a mode-`0600` logical backup before running any DDL statement:

```sh
pg_dump --no-owner --no-privileges --file persica-pre-rollback-0006.sql "$PERSICA_DATABASE_URL"
chmod 600 persica-pre-rollback-0006.sql
```

3. Inspect the applied migration `0006` schema objects in `psql` (`\dt`, `\d client`, `\d "grant"`, `\d parked_request`, `\d grant_code`, and `\d grant_token`), then execute the reversal inside one explicit transaction:

```sql
BEGIN;

DROP TABLE IF EXISTS replay_jti;
DROP TABLE IF EXISTS par_request;

DELETE FROM "grant" WHERE grant_kind = 'client_credentials';

ALTER TABLE grant_token
    DROP COLUMN IF EXISTS dpop_jkt;

ALTER TABLE grant_code
    DROP COLUMN IF EXISTS dpop_jkt;

ALTER TABLE parked_request
    DROP COLUMN IF EXISTS dpop_jkt;

ALTER TABLE "grant"
    DROP COLUMN IF EXISTS dpop_jkt,
    DROP COLUMN IF EXISTS grant_kind;

DELETE FROM client
 WHERE auth_method = 'private_key_jwt'
    OR cardinality(redirect_uris) = 0;

ALTER TABLE client
    DROP CONSTRAINT IF EXISTS client_redirects_for_auth_code_check,
    DROP CONSTRAINT IF EXISTS client_auth_method_material_check,
    DROP COLUMN IF EXISTS dpop_bound_access_tokens,
    DROP COLUMN IF EXISTS require_par,
    DROP COLUMN IF EXISTS grant_types,
    DROP COLUMN IF EXISTS public_jwks,
    DROP COLUMN IF EXISTS auth_method,
    ADD CONSTRAINT client_redirect_uris_check CHECK (cardinality(redirect_uris) >= 1);

DELETE FROM _sqlx_migrations WHERE version = 6;
UPDATE instance SET schema_version = 5 WHERE id = 1;

COMMIT;
```

4. Restore your prior configuration file (removing `[dpop]`, `policy.par_request_lifetime_seconds`, `policy.require_pushed_authorization_requests`, `clients[].jwks_file`, `clients[].grant_types`, `clients[].require_pushed_authorization_requests`, and `clients[].dpop_bound_access_tokens`) and start the earlier `persica` binary.
5. Probe `/readyz` over TLS 1.3 and confirm that the server returns HTTP `200` with `{"status":"ready","checks":{"signing":"ok","store":"ok"}}`.
