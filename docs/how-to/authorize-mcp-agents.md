# Authorizing MCP Clients and Enterprise Agents

This guide shows operators and integrators how to configure, verify, observe, and roll back Model Context Protocol (MCP) and enterprise agent authorization in `persica`. Four capabilities work together so agents can discover endpoints dynamically, request narrow tool permissions, step up authentication for sensitive calls, and cross enterprise trust boundaries safely:

- **Dynamic client discovery (CIMD):** Clients identify themselves by an HTTPS metadata URL instead of manual pre-registration.
- **Tool-level permissions (RFC 9396 RAR):** Requests name structured resource and action details alongside or instead of flat scopes.
- **Step-up authentication (RFC 9470):** High-risk tool calls challenge the client for stronger sign-in assurance (`urn:carozo:acr:2`) or fresher authentication (`max_age`).
- **Cross-domain enterprise delegation (ID-JAG):** Two-leg assertion exchange bridging an identity provider and a separate resource authorization server.

## Prerequisites and Security Model

Before you configure MCP or enterprise agent authorization, verify that the following prerequisites exist:

- A running `persica` deployment configured with TLS 1.3 and HTTP/2 (`h2`) under `[server]` and `[tls]`.
- An isolated `[admin]` TLS 1.3 and HTTP/2 listener with a mode-`0600` Bearer token verifier (`admin.token_verifier`) for querying audit records and managing clients or trusted issuers at runtime.
- PostgreSQL 18 migrated to schema version `13` with `persica migrate --config <path>` when grants, parked step-up requirements, and `authorization_details` must persist across restarts. See [Deploying with PostgreSQL Persistence](deploy-with-postgresql.md) for migration commands.

Four architectural controls govern agent and MCP authorization (see [System Architecture](../architecture/architecture.md) and [Domain Model](../architecture/domain-model.md)):

- **Isolated CIMD resolver (`[cimd]`):** Dynamic URL-based `client_id` resolution defaults to disabled (`enabled = false`). When enabled, outbound metadata fetches enforce SSRF-pinned TLS 1.3 (`h2` by default, or opt-in `[cimd].allow_http1_fallback = true`), refuse `3xx` redirects, cap responses at 32 KiB, cache results with per-host circuit breaking, and enforce operator ceilings.
- **Isolated ID-JAG verification:** The server rejects `oauth-id-jag+jwt` on generic federation grants and verifies ID-JAG assertions strictly with RFC 10070 single-string `aud == issuer`, exact `client_id` and `resource` binding, and mandatory single-use `jti` replay protection.
- **Bounded RFC 9396 `authorization_details`:** Payloads enforce strict byte (`4,096`), item (`8`), depth (`4`), and extension-key (`8`) limits against per-client `authorization_details_types` and `audience`. Consent pages render HTML-escaped summaries under zero-JavaScript Content Security Policy (CSP), and downscoping requires exact extension equality.
- **Atomic RFC 9470 step-up enforcement:** Interactive `at+jwt` access tokens always emit `auth_time`, `acr`, and `amr`. Sign-in admission enforces `required_acr` atomically, consuming the parked handle without creating a session on failure and redirecting with `error=unmet_authentication_requirements`.

## Enabling Client ID Metadata Documents

Add a `[cimd]` table to your `persica` configuration to accept HTTPS metadata document URLs as `client_id` values in interactive OAuth 2.1, PAR, and MCP authorization flows.

### Choosing Allowlist or Public Trust Mode

Select `mode = "allowlist"` for enterprise deployments where only approved client metadata hosts can register dynamically, or select `mode = "public"` for open ecosystems where any globally routable TLS 1.3 HTTPS host (`h2` by default, or HTTP/1.1 when `allow_http1_fallback = true`) not listed in `denied_hosts` is permitted:

```toml
[cimd]
enabled = true
mode = "allowlist"
allowed_hosts = ["clients.mcp.example.test", "agents.partner.example.test"]
denied_hosts = ["blocked.partner.example.test"]
allowed_audiences = ["https://mcp.example.test"]
allowed_scopes = ["openid", "mcp:read", "mcp:delete"]
authorization_details_types = ["mcp_tool"]
require_par = true
dpop_bound_access_tokens = true
allow_public = true
allow_private_key_jwt = true
max_token_lifetime_seconds = 300
# Optional custom CA bundle trusted in addition to built-in Mozilla WebPKI roots.
# ca_bundle = "/etc/persica/cimd-ca.pem"
allow_loopback_for_tests = false
# Default h2-only; set true only for TLS 1.3 HTTP/1.1-only CIMD hosts.
allow_http1_fallback = false
```

Follow these operational rules when configuring `[cimd]`:

- Set `allowed_hosts` to at least one hostname when `enabled = true` and `mode = "allowlist"`. Omit `allowed_hosts` when `mode = "public"`.
- Set `allowed_audiences` and `allowed_scopes` to the maximum resource and scope ceilings permitted for dynamic CIMD clients. Dynamic metadata documents cannot declare audiences outside `allowed_audiences` or enable `client_credentials`, `token-exchange`, or `jwt-bearer`.
- Keep `allow_loopback_for_tests = false` in production so that outbound metadata fetches reject loopback, RFC 1918, cloud metadata (`169.254.0.0/16`), and private IPv6 destinations.
- Leave `allow_http1_fallback = false` unless a third-party TLS 1.3 CIMD host negotiates only HTTP/1.1 or omits ServerHello ALPN. Enabling fallback keeps `h2` preferred, enforces TLS 1.3, and preserves every SSRF, redirect-refusal, and 32 KiB body-cap check on single-use connections.
- CIMD clients authenticating with `private_key_jwt` must embed bounded inline public `jwks` (`1` to `8` keys) inside the metadata document. Metadata documents containing `client_secret`, `client_secret_expires_at`, or remote `jwks_uri` fail closed with `client_metadata_rejected`.

Restart `persica` and verify that discovery metadata advertises `"client_id_metadata_document_supported":true`:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  https://persica.example.test/.well-known/oauth-authorization-server
```

## Configuring Rich Authorization Requests and Step-Up Authentication

Declare allowlisted RFC 9396 `authorization_details` type identifiers on each registered client (`[[clients]].authorization_details_types`) or on `[cimd].authorization_details_types`. Discovery publishes the sorted union under `authorization_details_types_supported` whenever at least one type is configured.

```toml
[[clients]]
identifier = "mcp-agent-app"
client_type = "native"
redirect_uris = ["http://127.0.0.1:5173/callback"]
scopes = ["openid", "mcp:read", "mcp:delete"]
audience = ["https://mcp.example.test"]
authorization_details_types = ["mcp_tool"]
require_pushed_authorization_requests = true
dpop_bound_access_tokens = true
```

Apply these protocol rules for structured tool permissions and step-up flows:

- Clients can send `authorization_details` alongside `scope` or omit `scope` completely per RFC 9396 section 3.1. When a request omits `scope` while supplying valid `authorization_details`, the token response omits `"scope"` and carries `"authorization_details"` in both the JSON response and the signed `at+jwt`.
- Every URI listed in `locations` must belong to the registered `audience` of the client (or `[cimd].allowed_audiences`). Requests naming an unlisted `type`, unauthorized `locations`, malformed JSON, duplicate keys, or broadened permissions on refresh or token exchange fail closed with `invalid_authorization_details`.
- Resource servers requiring strong or recent authentication return HTTP `401` with `WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="urn:carozo:acr:2", max_age=60`. The client repeats `/oauth2/par` or `/oauth2/authorize` with `acr_values=urn:carozo:acr:2` and `max_age=60`.
- When `required_acr` is `urn:carozo:acr:2`, passkey options from `POST /oauth2/webauthn/authenticate/options` return `"user_verification":"required"`, and password sign-in requires an enrolled TOTP or recovery code. Principals who authenticate only at `urn:carozo:acr:1` fail closed with `error=unmet_authentication_requirements` and emit `step_up_unmet`.

## Configuring Two-Leg ID-JAG Enterprise Federation

Enterprise-Managed Authorization separates token issuance across two `persica` trust domains. In Leg 1, an Enterprise Identity Provider (IdP) issues a signed `oauth-id-jag+jwt` assertion. In Leg 2, a Resource Authorization Server (Resource AS) exchanges that assertion for a resource-bound `at+jwt` access token.

### Configuring the Enterprise Identity Provider (Leg 1)

On the Enterprise IdP, authorize the calling client for `urn:ietf:params:oauth:grant-type:token-exchange` and add one or more `[[clients.delegation_policy.id_jag_targets]]` blocks (up to `16` targets per client):

```toml
[[clients]]
identifier = "mcp-agent-idp"
client_type = "web"
jwks_file = "/etc/persica/clients/mcp-agent-idp.jwks.json"
redirect_uris = ["https://agent.example.test/callback"]
scopes = ["openid", "mcp:read"]
audience = ["https://mcp.example.test"]
authorization_details_types = ["mcp_tool"]
grant_types = [
  "authorization_code",
  "client_credentials",
  "urn:ietf:params:oauth:grant-type:token-exchange",
]

[clients.delegation_policy]
allow_local_subject_tokens = true
max_actor_depth = 2

[[clients.delegation_policy.id_jag_targets]]
target_issuer = "https://resource-as.example.test"
allowed_resources = ["https://mcp.example.test"]
target_client_id = "mcp-agent-rs"
allowed_scopes = ["mcp:read"]
max_lifetime_seconds = 120
```

When the agent posts `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` with `requested_token_type=urn:ietf:params:oauth:token-type:id-jag`, `audience=https://resource-as.example.test`, and `resource=https://mcp.example.test`, the IdP returns HTTP `200` with `"token_type":"N_A"`, `"issued_token_type":"urn:ietf:params:oauth:token-type:id-jag"`, and a signed `oauth-id-jag+jwt` carrying `iss`, `sub`, `aud`, `resource`, `client_id`, `jti`, `iat`, `exp`, optional `scope`, optional `authorization_details`, and optional `act`.

### Configuring the Resource Authorization Server (Leg 2)

On the Resource AS, register the Enterprise IdP in `[[trusted_issuers]]` with `"id_jag"` (or `"urn:ietf:params:oauth:token-type:id-jag"`) in `allowed_grants`, and register the target client for `urn:ietf:params:oauth:grant-type:jwt-bearer`:

```toml
[[trusted_issuers]]
id = "enterprise-idp"
issuer_url = "https://idp.example.test"
jwks_uri = "https://idp.example.test/oauth2/jwks"
allowed_algorithms = ["ES256", "Ed25519"]
accepted_audiences = ["https://resource-as.example.test"]
allowed_grants = ["id_jag"]
allowed_scopes = ["mcp:read"]
subject_rules = [{ kind = "any" }]
replay_policy = "require_unique_jti"
max_token_age_seconds = 300
enabled = true

[[clients]]
identifier = "mcp-agent-rs"
client_type = "web"
jwks_file = "/etc/persica/clients/mcp-agent-rs.jwks.json"
scopes = ["mcp:read"]
audience = ["https://mcp.example.test"]
authorization_details_types = ["mcp_tool"]
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
```

You can also provision `authorization_details_types`, `delegation_policy.id_jag_targets`, and `id_jag` trusted issuers dynamically through `POST` and `PUT /admin/v1/clients`, `POST` and `PUT /admin/v1/trusted-issuers`, unary gRPC (`persica.admin.v1.AdminService`), or `persica reconcile`.

## Running the Sample MCP Resource Server and Agent Client

To exercise discovery, CIMD, PAR, DPoP, tool-level permissions, TOTP step-up, and two-leg ID-JAG locally on loopback inside `nix develop`, follow the runnable walkthrough in [Sample MCP Agent Client](../../examples/mcp-agent-client/README.md). That walkthrough starts both local `persica` servers, the embedded CIMD metadata host, the companion [Sample MCP Protected Resource Server](../../examples/mcp-resource-server/README.md), and the sample agent client in sequence.

## Verifying End-to-End Agent Authorization

Run the automated end-to-end MCP and agent authorization test suite against the in-memory backend:

```sh
cargo nextest run -p persica-server --test e2e_mcp_agents --locked
```

To also verify PostgreSQL 18 (schema version `13`) persistence across all end-to-end suites, run the PostgreSQL verification runner:

```sh
cargo xtask verify-postgres
```

On a Nix host, run the equivalent flake application:

```sh
nix run .#verify-postgres
```

This suite verifies interactive MCP `2026-07-28` authorization with CIMD (`none` and `private_key_jwt` inline `jwks`) and confirms refusal of `client_secret`, redirects, and private-IP SSRF targets. It also verifies two-leg ID-JAG issuance and exchange (including `jti` replay and cross-protocol refusal), RFC 9470 step-up via passkey user verification and TOTP, and RFC 9396 `authorization_details` consent rendering, empty-scope handling, and subset downscoping.

## Observing Agent and MCP Audit Events

Query `/admin/v1/audit` on the isolated `[admin]` listener to inspect the six agent and MCP audit event kinds:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'authorization: Bearer <admin-token>' \
  'https://127.0.0.1:8443/admin/v1/audit?event=client_metadata_rejected&limit=50'
```

Monitor these closed `AuditEventKind` labels across `/admin/v1/audit` and Prometheus `persica_audit_events_total{event="..."}`:

| Audit event kind | Meaning | Carried domain fields |
| --- | --- | --- |
| `client_metadata_resolved` | Dynamic CIMD metadata document passed policy validation | `client` (`ClientMetadataUrl`) |
| `client_metadata_rejected` | CIMD fetch or metadata document failed validation | `reason` (`CimdRejectionReason`: `disabled`, `disallowed_origin`, `malformed_document`, `client_id_mismatch`, `forbidden_secret`, `unsupported_auth_method`, or `policy_violation`) |
| `id_jag_issued` | Enterprise IdP issued a signed `oauth-id-jag+jwt` assertion | `client`, `target_issuer` |
| `id_jag_exchanged` | Resource AS exchanged a verified ID-JAG for an `at+jwt` token | `grant`, `client`, `issuer` (`TrustedIssuerId`) |
| `step_up_unmet` | Interactive request or admission failed required `acr_values` | `client`, `required_acr` (`urn:carozo:acr:1` or `urn:carozo:acr:2`) |
| `authorization_details_refused` | Request carried malformed, disallowed, or broadening `authorization_details` | `client` |

Consult [Domain Model](../architecture/domain-model.md) and [HTTP Endpoints Reference](../reference/http-endpoints.md) for complete schemas and error responses.

## Rolling Back MCP and Agent Controls

Apply the narrowest reversal step to disable dynamic metadata, ID-JAG federation, or rich authorization details without interrupting standard OAuth 2.1 clients:

### Disabling Client ID Metadata Documents

1. Set `enabled = false` in `[cimd]` (or remove the `[cimd]` table from your configuration file).
2. Restart `persica serve --config <path>`.
3. Verify that `GET /readyz` returns HTTP `200 OK` and that `GET /.well-known/oauth-authorization-server` omits `client_id_metadata_document_supported`.
4. Confirm that URL-formatted `client_id` requests fail closed with zero outbound network fetches and record `client_metadata_rejected` with `reason: "disabled"`.

### Revoking ID-JAG Issuance or Resource AS Trust

- **On the Enterprise IdP:** Remove the affected entry from `delegation_policy.id_jag_targets` via `PUT /admin/v1/clients/{client_id}` (or `persica.admin.v1.AdminService/PutClient` or `persica reconcile`) and update your TOML configuration. New Leg 1 requests targeting that Resource AS fail closed immediately with `invalid_target`.
- **On the Resource AS:** Remove `"id_jag"` from `allowed_grants` or set `"enabled": false` via `PUT /admin/v1/trusted-issuers/{id}` (or `persica.admin.v1.AdminService/PutTrustedIssuer`). To revoke already-issued tokens immediately, suspend the target client via `PUT /admin/v1/clients/{client_id}/status` with `{"status":"suspended"}`.

### Disabling Rich Authorization Details

Remove `authorization_details_types` from the affected client via `PUT /admin/v1/clients/{client_id}` (and from `[cimd]` if enabled). Subsequent requests carrying `authorization_details` fail closed with `invalid_authorization_details`, and discovery omits `authorization_details_types_supported` once no configured client or CIMD policy lists a type.

### Restoring PostgreSQL State Before Schema Version 11

Rolling back PostgreSQL migration `0011` drops `client.authorization_details_types`, `parked_request.required_acr`, and `authorization_details_json` columns on `parked_request`, `"grant"`, and `grant_token`, and removes `id_jag` from `trusted_issuer.allowed_grants`. Restore from a pre-migration `pg_dump` backup created per [Backing Up and Restoring PostgreSQL State](backup-and-restore.md) before downgrading to an earlier `persica` binary.
