# Sample MCP Protected Resource Server

In this walkthrough, you run a minimal Model Context Protocol (MCP) protected resource server against a local `persica` instance. The resource server publishes RFC 9728 Protected Resource Metadata, verifies `at+jwt` signatures against the Authorization Server JWKS endpoint, validates RFC 9396 `authorization_details`, enforces optional DPoP sender binding, and triggers RFC 9470 step-up challenges for high-risk tools. This sample requires only Python 3, `curl`, and `openssl`, with no third-party packages.

## What the Sample Holds

The following table lists each file in this directory and its purpose:

| File | Contents |
| --- | --- |
| `server.py` | TLS 1.3 protected resource server hosting RFC 9728 discovery metadata and two guarded MCP tool endpoints |
| `README.md` | This walkthrough and endpoint reference |

## What the Sample Is Not

Review the following boundaries before reusing code from this directory:

- This sample is not a production resource server. It targets local development and protocol verification.
- This sample stores DPoP proof `jti` replay state in bounded in-memory storage and does not persist replay state across process restarts.
- This sample does not terminate mutual TLS client authentication and rejects `cnf.x5t#S256` certificate-bound tokens.
- This sample relies on `curl` and `openssl` subprocess calls rather than an embedded TLS and cryptographic library.

## Exposed Endpoints

The `server.py` script listens over TLS 1.3 on `https://127.0.0.1:9090` by default and exposes three endpoints:

| Method and path | Security requirement | Failure behavior |
| --- | --- | --- |
| `GET /.well-known/oauth-protected-resource` | Public RFC 9728 metadata returning `resource`, `authorization_servers`, `scopes_supported`, `bearer_methods_supported`, and `authorization_details_types_supported` | Returns HTTP `200` with JSON metadata |
| `POST /mcp/tools/read` | Verified `at+jwt` with `aud` matching `resource`, valid DPoP proof when `cnf.jkt` is present, and `authorization_details` granting `type: "mcp_tool"` with action `"read"` | Returns HTTP `401` with `WWW-Authenticate: Bearer` or `DPoP` on authentication failure, or HTTP `403` with `error="insufficient_scope"` when the `"read"` action is absent |
| `POST /mcp/tools/delete` | All `read` verification rules plus `authorization_details` action `"delete"`, `acr: "urn:carozo:acr:2"`, and fresh `auth_time` within `max_age` seconds | Returns HTTP `403` with `error="insufficient_scope"` when the `"delete"` action is absent, or HTTP `401` with `error="insufficient_user_authentication", acr_values="urn:carozo:acr:2", max_age=60, resource_metadata="..."` when `acr` or `auth_time` is insufficient |

## Step 1: Start the Authorization Server

Run `persica` with the Resource Authorization Server configuration in [Sample MCP Agent Client](../mcp-agent-client/README.md) from the repository root:

```sh
cargo run -p persica-server --bin persica --locked -- serve --config examples/mcp-agent-client/resource-as.example.toml
```

The Authorization Server binds `127.0.0.1:8080` over TLS 1.3 and HTTP/2 and publishes signing keys at `https://127.0.0.1:8080/oauth2/jwks`.

## Step 2: Start the MCP Resource Server

Run the resource server from the repository root in a second terminal inside `nix develop`:

```sh
python3 examples/mcp-resource-server/server.py \
    --listen 127.0.0.1:9090 \
    --resource https://127.0.0.1:9090 \
    --issuer https://127.0.0.1:8080 \
    --ca-cert fixtures/tls/dev-certificate.pem \
    --tls-cert fixtures/tls/dev-certificate.pem \
    --tls-key fixtures/tls/dev-key.pem
```

The server binds `https://127.0.0.1:9090` over TLS 1.3 using the development certificate fixture.

## Step 3: Verify Protected Resource Metadata

Query the RFC 9728 metadata document and verify that an unauthenticated tool call returns the RFC 9728 `WWW-Authenticate` challenge:

```sh
curl -fsS --cacert fixtures/tls/dev-certificate.pem \
    https://127.0.0.1:9090/.well-known/oauth-protected-resource
curl -i -sS --cacert fixtures/tls/dev-certificate.pem \
    -X POST https://127.0.0.1:9090/mcp/tools/read
```

The metadata response lists `https://127.0.0.1:8080` under `authorization_servers` and `"mcp_tool"` under `authorization_details_types_supported`. The unauthenticated `POST` call returns HTTP `401` with `WWW-Authenticate: Bearer resource_metadata="https://127.0.0.1:9090/.well-known/oauth-protected-resource"`.

## What the Resource Server Verifies

Each request to `/mcp/tools/read` and `/mcp/tools/delete` passes the following checks in order:

1. Parses the compact JWS with duplicate-key rejection, forbids header parameters `jwk`, `jku`, `x5u`, `x5c`, `crit`, and `b64`, and requires `typ: "at+jwt"`.
2. Fetches and caches `/oauth2/jwks` from the configured Authorization Server over TLS 1.3 HTTP/2 and refreshes on an unknown `kid`.
3. Verifies the `ES256`, `ES384`, or `Ed25519` signature cryptographically with `openssl`.
4. Validates `iss`, `aud` equality with `resource`, `exp`, and `iat`.
5. Rejects any `cnf` claim that is not a single-key `cnf.jkt` object, including `cnf.x5t#S256` mutual TLS bindings. When `cnf.jkt` is present, requires `Authorization: DPoP` and forbids `jku`, `x5u`, `x5c`, `crit`, and `b64` in the `DPoP` proof header. Verifies the proof signature, RFC 7638 thumbprint, `htm`, `htu`, `ath`, `iat`, and bounded in-memory `(jkt, jti)` replay protection.
6. Confirms that `authorization_details` contains a `type: "mcp_tool"` object permitting the requested action for this `resource`, returning HTTP `403` with `insufficient_scope` otherwise.
7. For `/mcp/tools/delete`, verifies that `acr` equals `"urn:carozo:acr:2"` and that `auth_time` is within `max_age` seconds, returning an RFC 9470 challenge with the active `Bearer` or `DPoP` scheme otherwise.
