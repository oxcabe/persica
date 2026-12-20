# Federating Cloud Workloads and Governing Non-Human Identities

This guide shows operators and platform integrators how to authenticate non-human workloads in `persica` without static shared secrets. Follow these procedures to federate cloud tokens, terminate mutual TLS client certificates, delegate downstream API calls, and enforce per-workload quotas and instant suspension.

## Choosing a Workload Authentication Pattern

Select the authentication pattern that matches your deployment environment and jump directly to its setup section:

| Deployment scenario | Authentication pattern | Where to start |
| --- | --- | --- |
| Kubernetes ServiceAccounts or continuous-integration OIDC tokens | `federated_jwt` (`jwt-bearer`) | [Configuring External Trusted Issuers and Federation](#configuring-external-trusted-issuers-and-federation) |
| Service mesh or cluster workloads with CA-signed X.509 or SPIFFE certificates | `tls_client_auth` on `[mtls]` (see [Integrate SPIRE Workload Identities](integrate-spire.md) for SPIRE) | [Configuring the Dedicated Mutual TLS Listener](#configuring-the-dedicated-mutual-tls-listener) |
| Edge services with pinned self-signed client certificates | `self_signed_tls_client_auth` | [Configuring the Dedicated Mutual TLS Listener](#configuring-the-dedicated-mutual-tls-listener) and [Registering Workload Clients and Delegation Policies](#registering-workload-clients-and-delegation-policies) |
| Microservice calling downstream APIs on behalf of a user or caller | RFC 8693 delegation-only `token-exchange` | [Registering Workload Clients and Delegation Policies](#registering-workload-clients-and-delegation-policies) |

## Prerequisites and Security Model

Before you configure workload federation or mutual TLS, verify that the following prerequisites exist:

- A running `persica` deployment configured with TLS 1.3 and HTTP/2 (`h2`) under `[server]` and `[tls]`.
- An isolated `[admin]` TLS 1.3 and HTTP/2 listener with a mode-`0600` Bearer token verifier (`admin.token_verifier`), and optional `admin.grpc_enabled = true` for unary gRPC management.
- PostgreSQL 18 migrated with `persica migrate --config <path>` when trusted issuers, workload clients, grants, and single-use replay entries must persist across restarts or stateless replicas. See [Deploying with PostgreSQL Persistence](deploy-with-postgresql.md) for setup commands.

The following controls protect federated workloads and non-human credentials (see [System Architecture](../architecture/architecture.md) and [Domain Model](../architecture/domain-model.md)):

- **Isolated verify-only external RSA:** `persica` verifies external `RS256` and `PS256` assertions (`2048` to `4096` bits, odd `e >= 65537`) alongside `ES256`, `ES384`, `Ed25519`, and `ML-DSA`. First-party signing remains strictly free of RSA.
- **SSRF-pinned remote JWKS fetching:** Outbound JWKS fetches resolve DNS once, block loopback, private, and cloud metadata (`169.254.0.0/16`) ranges, refuse `3xx` redirects, and cap responses at 64 KiB. Connections require TLS 1.3 (`h2` by default, or opt-in `[federation].allow_http1_fallback = true`) and coalesce unknown-`kid` refreshes under a per-issuer cooldown.
- **Dedicated mutual TLS listener:** Terminating RFC 8705 client certificates on `[mtls].listen` keeps human browsers on `[server].listen` free of TLS `CertificateRequest` prompts. The listener enforces per-trust-domain SPIFFE CA isolation and mutually exclusive `cnf.jkt` or `cnf.x5t#S256` token binding.
- **Delegation-only token exchange:** RFC 8693 exchanges preserve the original subject, cap nested `act` chains at depth 4, intersect scopes strictly, and cap lifetimes at input token expiry. The server never issues refresh tokens or impersonated tokens.
- **Post-authentication workload quotas and instant suspension:** Per-client `tokens_per_minute` limits run only after cryptographic authentication succeeds so spoofed traffic cannot exhaust victim quotas. Suspending or deleting a client revokes all active grants for that client atomically.

## Configuring External Trusted Issuers and Federation

Register external identity providers in `[[trusted_issuers]]` and tune outbound JWKS client behavior in `[federation]`. Every trusted issuer requires an exact `https://` `issuer_url`, one key source (`jwks_uri`, `static_jwks`, or `static_jwks_file`), an algorithm allowlist, authorized grant types, maximum scopes, and non-empty linear `subject_rules`.

### Configuring Federation Defaults and Static or Live Issuers

Add `[federation]` and `[[trusted_issuers]]` entries to your `persica` TOML configuration file. The example below registers a Kubernetes ServiceAccount issuer using a pinned static JWKS file, a SPIFFE JWT-SVID issuer, and a continuous-integration OIDC provider using live TLS 1.3 `h2` JWKS fetching:

```toml
[federation]
# Optional custom PEM CA bundle trusted in addition to built-in Mozilla WebPKI roots.
# jwks_ca_bundle = "/etc/persica/federation-ca.pem"
jwks_refresh_cooldown_seconds = 30
allow_private_jwks_for_tests = false
# Default h2-only; set true only for TLS 1.3 HTTP/1.1-only JWKS hosts.
allow_http1_fallback = false

[[trusted_issuers]]
id = "k8s-prod-cluster"
issuer_url = "https://kubernetes.default.svc.cluster.local"
static_jwks_file = "/etc/persica/issuers/k8s-prod.jwks.json"
allowed_algorithms = ["RS256", "ES256"]
accepted_audiences = ["https://persica.example.test"]
allowed_grants = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
allowed_scopes = ["payments:read", "payments:write"]
replay_policy = "enforce_if_jti_present"
max_token_age_seconds = 3600
enabled = true

[[trusted_issuers.subject_rules]]
kind = "prefix"
value = "system:serviceaccount:payments:"

[[trusted_issuers]]
id = "spiffe-prod"
issuer_url = "https://oidc.spiffe.example.test"
jwks_uri = "https://oidc.spiffe.example.test/keys"
allowed_algorithms = ["ES256", "Ed25519"]
accepted_audiences = ["https://persica.example.test"]
allowed_grants = [
  "urn:ietf:params:oauth:grant-type:jwt-bearer",
  "urn:ietf:params:oauth:grant-type:token-exchange",
]
allowed_scopes = ["ledger:read"]
replay_policy = "single_use_token_digest"
max_token_age_seconds = 600
enabled = true

[[trusted_issuers.subject_rules]]
kind = "prefix"
value = "spiffe://prod.example.test/ns/ledger/sa/"

[[trusted_issuers]]
id = "ci-oidc"
issuer_url = "https://token.actions.example.test"
jwks_uri = "https://token.actions.example.test/.well-known/jwks"
allowed_algorithms = ["RS256", "PS256"]
accepted_audiences = ["https://persica.example.test"]
allowed_grants = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
allowed_scopes = ["artifacts:publish"]
replay_policy = "require_unique_jti"
max_token_age_seconds = 300
enabled = true

[[trusted_issuers.subject_rules]]
kind = "exact"
value = "repo:example-org/payments-service:ref:refs/heads/main"
```

Choose the `replay_policy` that matches the external issuer token format:

- `enforce_if_jti_present` (default): Enforces single-use replay protection whenever `jti` is present and permits short-lived assertions that omit `jti` (such as default Kubernetes projected ServiceAccount tokens).
- `require_unique_jti`: Rejects any assertion without a `jti` claim and enforces single use until expiry.
- `single_use_token_digest`: Enforces single use on every assertion by storing the domain-separated SHA-256 digest of the compact JWT until expiry, even when `jti` is absent.

Keep `federation.allow_private_jwks_for_tests = false` in production so that outbound JWKS fetches refuse private, loopback, and cloud metadata addresses. Leave `federation.allow_http1_fallback = false` unless an external TLS 1.3 JWKS host negotiates only HTTP/1.1. Consult [Configuration Reference](../reference/configuration.md) for every field bound and startup refusal.

### Managing Trusted Issuers Dynamically and Declaratively

To register or update a trusted issuer without restarting `persica`, send an idempotent `PUT /admin/v1/trusted-issuers/{id}` request (or call the unary `persica.admin.v1.AdminService/PutTrustedIssuer` gRPC RPC) on the isolated `[admin]` listener:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'authorization: Bearer <admin-token>' \
  -H 'content-type: application/json' \
  -X PUT \
  -d '{
    "id": "ci-oidc",
    "issuer_url": "https://token.actions.example.test",
    "jwks_uri": "https://token.actions.example.test/.well-known/jwks",
    "allowed_algorithms": ["RS256", "PS256"],
    "accepted_audiences": ["https://persica.example.test"],
    "allowed_grants": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
    "allowed_scopes": ["artifacts:publish"],
    "subject_rules": [
      {"kind": "exact", "value": "repo:example-org/payments-service:ref:refs/heads/main"}
    ],
    "replay_policy": "require_unique_jti",
    "max_token_age_seconds": 300,
    "enabled": true
  }' \
  https://127.0.0.1:8443/admin/v1/trusted-issuers/ci-oidc
```

For GitOps workflows, declare `[[trusted_issuers]]`, `[[clients]]`, and `[[principals]]` in one desired-state TOML file and apply it with `persica reconcile`:

```sh
persica reconcile \
  --file /etc/persica/reconcile/workloads.toml \
  --admin-url https://127.0.0.1:8443 \
  --admin-token-file /etc/persica/admin-token.raw \
  --ca-bundle /etc/persica/tls/ca.pem
```

The reconciler converges trusted issuers before clients so that newly declared `federated_jwt` clients always reference registered issuers, and prints a JSON summary including `trusted_issuers_created`, `trusted_issuers_updated`, and `trusted_issuers_deleted`.

## Configuring the Dedicated Mutual TLS Listener

Enable `[mtls]` to serve RFC 8705 client authentication (`tls_client_auth` and `self_signed_tls_client_auth`) and certificate-bound access tokens (`cnf.x5t#S256`) on a dedicated TLS 1.3 and HTTP/2 port without affecting human browser traffic on `[server].listen`.

```toml
[mtls]
listen = "0.0.0.0:8444"
public_url = "https://mtls.persica.example.test"
max_connections = 1024
client_ca_certs = ["/etc/persica/mtls/workload-ca.pem"]
allow_self_signed = true
reload_interval_seconds = 30

[mtls.spiffe_trust_bundles]
"prod.example.test" = "/etc/persica/mtls/spiffe-prod-bundle.pem"
"staging.example.test" = "/etc/persica/mtls/spiffe-staging-bundle.pem"
```

Follow these operational rules when configuring `[mtls]`:

- Set `mtls.listen` to a socket address distinct from `server.listen` and `admin.listen`.
- Set `mtls.public_url` to a root `https://` origin with no path, query, or fragment. When `[mtls]` is active, discovery metadata publishes `tls_client_certificate_bound_access_tokens: true` and `mtls_endpoint_aliases` for `/oauth2/par`, `/oauth2/token`, `/oauth2/revoke`, `/oauth2/introspect`, and `/oauth2/userinfo`, omitting `/oauth2/authorize` and `/oauth2/session/end`.
- Use `[mtls.spiffe_trust_bundles]` to map each SPIFFE trust domain (`a-z`, `0-9`, `.`, `-`, `_`) to its own PEM CA bundle file. A SPIFFE X.509-SVID leaf must carry exactly one `spiffe://<domain>/...` URI SAN and verifies strictly against the bundle registered for `<domain>`, while the verifier rejects multi-SPIFFE leaves. A certificate verified only against a SPIFFE bundle cannot authenticate general PKI `tls_client_auth` subjects such as `subject_dn`, `san_dns`, `san_ip`, `san_email`, or non-SPIFFE `san_uri`. For full Kubernetes SPIRE deployment and `spiffe-helper` native sidecar wiring, see [Integrate SPIRE Workload Identities](integrate-spire.md).
- Rotate general PKI CA and SPIFFE trust bundles live without restarting `persica` through an atomic acceptor swap. Set `mtls.reload_interval_seconds` (`1` to `86400`, independent of `tls.mode`) for automatic file-fingerprint polling, call `POST /admin/v1/tls/reload` (or gRPC `ReloadTlsCertificate`) for staged on-demand reloads, or send Unix `SIGHUP` to reload `[mtls]` trust paths and trust-domain maps from disk. Corrupt, empty, or oversized (`> 1 MiB`) bundles fail closed before commit and preserve prior trust anchors.
- Set `mtls.allow_self_signed = true` only when you register `self_signed_tls_client_auth` clients with pinned `mtls_cert_thumbprints`. Every presented certificate still must pass TLS 1.3 `CertificateVerify`, leaf size `<= 16 KiB`, chain length `<= 5`, non-CA `BasicConstraints`, `[notBefore, notAfter)` validity, and `id-kp-clientAuth` EKU checks when EKU is present.

Verify that `/.well-known/oauth-authorization-server` advertises `mtls_endpoint_aliases` after starting `persica`:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  https://persica.example.test/.well-known/oauth-authorization-server
```

## Registering Workload Clients and Delegation Policies

Register workload clients in `[[clients]]`, through `/admin/v1/clients`, through unary gRPC (`CreateClient` or `PutClient`), or through `persica reconcile`. Each client selects at most one authentication method and at most one sender constraint (`dpop_bound_access_tokens` or `tls_client_certificate_bound_access_tokens`, never both).

### Registering Mutual TLS, Federated JWT, and Token Exchange Clients

The following configuration illustrates all four workload registration patterns:

```toml
# 1. PKI mTLS client matching a SPIFFE URI SAN with cnf.x5t#S256 binding
[[clients]]
identifier = "ledger-spiffe-workload"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["ledger:read", "ledger:write"]
audience = ["https://ledger.example.test", "https://audit.example.test"]
tls_client_auth_san_uri = "spiffe://prod.example.test/ns/ledger/sa/writer"
tls_client_certificate_bound_access_tokens = true
owner_contact = "ledger-platform@example.test"
max_token_lifetime_seconds = 300
tokens_per_minute = 120

# 2. Pinned self-signed mTLS client (RFC 8705 section 2.2)
[[clients]]
identifier = "edge-collector"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["telemetry:write"]
audience = ["https://ingest.example.test"]
mtls_cert_thumbprints = ["<43-char-unpadded-base64url-sha256-der-thumbprint>"]
tls_client_certificate_bound_access_tokens = true
owner_contact = "edge-ops@example.test"
tokens_per_minute = 60

# 3. Secretless FederatedJwt workload client (RFC 7523 section 2.1)
[[clients]]
identifier = "payments-pod"
client_type = "web"
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
scopes = ["payments:read"]
audience = ["https://payments.example.test", "https://ledger.example.test"]
federated_issuer_id = "k8s-prod-cluster"
owner_contact = "payments-oncall@example.test"
max_token_lifetime_seconds = 300
tokens_per_minute = 300

[clients.federated_subject_match]
kind = "exact"
value = "system:serviceaccount:payments:payments-api"

# 4. Confidential delegation gateway performing RFC 8693 token exchange
[[clients]]
identifier = "api-gateway"
client_type = "web"
grant_types = ["urn:ietf:params:oauth:grant-type:token-exchange"]
scopes = ["payments:read", "ledger:read"]
audience = ["https://payments.example.test", "https://ledger.example.test"]
jwks_file = "/etc/persica/clients/api-gateway.jwks.json"
owner_contact = "gateway-team@example.test"
max_token_lifetime_seconds = 300
tokens_per_minute = 600

[clients.delegation_policy]
allow_local_subject_tokens = true
allowed_subject_issuers = ["spiffe-prod"]
max_actor_depth = 2
max_token_lifetime_seconds = 180
allowed_target_audiences = ["https://ledger.example.test"]
```

To compute the canonical 43-character unpadded base64url `x5t#S256` thumbprint of a client leaf certificate for `mtls_cert_thumbprints`, hash its raw DER octets:

```sh
openssl x509 -in workload-leaf.pem -outform DER \
  | openssl dgst -sha256 -binary \
  | python3 -c 'import base64, sys; print(base64.urlsafe_b64encode(sys.stdin.buffer.read()).rstrip(b"=").decode("ascii"))'
```

### Exchanging Workload Assertions and Narrowing Resource Audiences

Workloads exchange an external JWT with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and narrow the resulting access token `aud` claim using one or more RFC 8707 `resource` parameters:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer' \
  --data-urlencode 'client_id=payments-pod' \
  --data-urlencode "assertion=${K8S_SA_JWT}" \
  --data-urlencode 'scope=payments:read' \
  --data-urlencode 'resource=https://payments.example.test' \
  https://persica.example.test/oauth2/token
```

Gateways performing RFC 8693 delegation exchange submit `subject_token`, `subject_token_type`, and optional `actor_token`, `resource`, and `scope` parameters. For local RFC 8693 tokens, `id_token` subjects must bind `aud` to the calling client, `access_token` inputs must match their active grant confirmation claim, and local `actor_token` inputs must belong to the authenticated caller:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange' \
  --data-urlencode 'client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer' \
  --data-urlencode "client_assertion=${GATEWAY_CLIENT_JWT}" \
  --data-urlencode "subject_token=${CALLER_ACCESS_TOKEN}" \
  --data-urlencode 'subject_token_type=urn:ietf:params:oauth:token-type:access_token' \
  --data-urlencode 'requested_token_type=urn:ietf:params:oauth:token-type:access_token' \
  --data-urlencode 'resource=https://ledger.example.test' \
  --data-urlencode 'scope=ledger:read' \
  https://persica.example.test/oauth2/token
```

Workloads authenticating over mutual TLS call the `mtls_endpoint_aliases.token_endpoint` URL with their client certificate and private key:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  --cert /var/run/spiffe/svid.pem \
  --key /var/run/spiffe/svid.key \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' \
  --data-urlencode 'client_id=ledger-spiffe-workload' \
  --data-urlencode 'scope=ledger:read' \
  --data-urlencode 'resource=https://ledger.example.test' \
  https://mtls.persica.example.test/oauth2/token
```

Any `resource` URI that is unregistered, empty, relative, or carries a fragment or userinfo returns HTTP `400 Bad Request` with `{"error":"invalid_target"}`.

## Governing Non-Human Lifecycles and Incident Response

Non-human clients support four lifecycle controls that limit blast radius during credential leaks or job termination:

1. **Instant suspension and atomic active-grant revocation:** Suspend a compromised workload through `PUT /admin/v1/clients/{client_id}/status` or the unary gRPC `persica.admin.v1.AdminService/SetClientStatus` RPC:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'authorization: Bearer <admin-token>' \
  -H 'content-type: application/json' \
  -X PUT \
  -d '{"status":"suspended"}' \
  https://127.0.0.1:8443/admin/v1/clients/payments-pod/status
```

The endpoint sets the client status to `suspended` first, atomically revokes every active grant belonging to that client via `Grants::revoke_by_client`, emits a `client_status_changed` audit event carrying `revoked_grants`, and returns HTTP `200 OK`:

```json
{"client_id":"payments-pod","status":"suspended","revoked_grants":3}
```

Every subsequent protocol request from that client fails closed immediately, and `/oauth2/introspect` and `/oauth2/userinfo` report revoked tokens as inactive immediately. Deleting a client through `DELETE /admin/v1/clients/{client_id}` (or `persica.admin.v1.AdminService/DeleteClient`) also revokes every active grant belonging to that client immediately.

2. **Ephemeral client expiration (`expires_at_ms`):** Register short-lived job or migration clients with `expires_at_ms` set to a Unix epoch millisecond timestamp. Once `now >= expires_at_ms`, every protocol request fails closed and records `client_expired_rejected`.
3. **Per-JWK validity windows (`nbf` and `exp`):** For `private_key_jwt` clients, include optional integer Unix-second `nbf` and `exp` members on individual entries inside `jwks.keys` (with `nbf < exp`). Keys outside `[nbf, exp)` are refused automatically without manual removal.
4. **Post-authentication workload token quotas (`tokens_per_minute`):** Set `tokens_per_minute` (`1` to `60000`) on each workload client. Process-local `MemoryQuotaLimiter` enforces this limit per replica in memory; excess token requests after successful authentication return HTTP `429 Too Many Requests` with a `Retry-After` header and record `client_rate_limited`.

## Verifying Workload Federation End to End

Run the automated workload federation integration test suite against the in-memory backend:

```sh
cargo nextest run -p persica-server --test e2e_workloads --locked
```

To also verify PostgreSQL 18 persistence across all workload and federation suites, run the PostgreSQL verification runner:

```sh
cargo xtask verify-postgres
```

On a Nix host, run the equivalent flake application:

```sh
nix run .#verify-postgres
```

This suite verifies RFC 8705 mutual TLS (`tls_client_auth`, `self_signed_tls_client_auth`, SPIFFE trust-domain isolation, and `cnf.x5t#S256` binding), RFC 8707 `resource` narrowing, delegation-only RFC 8693 token exchange, RFC 7523 `jwt-bearer` federation, SSRF blocking, post-authentication quotas, and instant client suspension.

## Observing Workload Health, Audit Events, and Metrics

Query `/admin/v1/audit` on the isolated `[admin]` listener to inspect workload federation and lifecycle events:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'authorization: Bearer <admin-token>' \
  'https://127.0.0.1:8443/admin/v1/audit?event=client_status_changed&limit=50'
```

Monitor these closed audit event kinds and Prometheus series on `GET /metrics`:

- `token_exchanged`, `jwt_bearer_issued`, `external_assertion_rejected`, `mtls_client_auth_failed`, and `mtls_trust_bundles_reloaded` for federation, mutual TLS traffic, and live trust-bundle rotation.
- `client_status_changed`, `client_expired_rejected`, and `client_rate_limited` for non-human lifecycle enforcement.
- `trusted_issuer_registered`, `trusted_issuer_updated`, and `trusted_issuer_deleted` for federation trust-store changes.
- `persica_mtls_trust_bundle_reloads_total{outcome}` (`succeeded` or `failed`) for live mutual TLS trust-bundle reloads.
- `persica_http_requests_total{surface="admin",route="admin_client_status"}` and `persica_http_requests_total{surface="admin",route="admin_trusted_issuers"}` for administrative workload API traffic.

Consult [HTTP Endpoints Reference](../reference/http-endpoints.md) and [Domain Model](../architecture/domain-model.md) for complete wire contracts and audit schemas.

## Reversing Changes and Rolling Back Workload Controls

Choose the narrowest reversal step that restores service without widening trust:

### Reactivating a Suspended Client

After rotating the workload signing key, certificate, or external identity binding, reactivate the client without restarting `persica`:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'authorization: Bearer <admin-token>' \
  -H 'content-type: application/json' \
  -X PUT \
  -d '{"status":"active"}' \
  https://127.0.0.1:8443/admin/v1/clients/payments-pod/status
```

Previously revoked grants remain revoked, so the workload must acquire fresh tokens after reactivation.

### Disabling or Removing a Trusted Issuer

To halt federation from an external issuer immediately while preserving its configuration for forensics, update the policy with `"enabled": false` via `PUT /admin/v1/trusted-issuers/{id}`. To remove the issuer permanently, call `DELETE /admin/v1/trusted-issuers/{id}` (or `persica.admin.v1.AdminService/DeleteTrustedIssuer`), remove the `[[trusted_issuers]]` entry from your TOML configuration or reconcile state file, and verify that `GET /admin/v1/trusted-issuers/{id}` returns HTTP `404 Not Found`.

### Disabling the Dedicated Mutual TLS Listener

1. Migrate any `tls_client_auth` or `self_signed_tls_client_auth` clients to `private_key_jwt` or `federated_jwt` (or suspend and remove them).
2. Remove the `[mtls]` table from your `persica` configuration file.
3. Restart `persica serve --config <path>`.
4. Verify that `GET /readyz` returns HTTP `200 OK` and that `GET /.well-known/oauth-authorization-server` omits `mtls_endpoint_aliases` and `tls_client_certificate_bound_access_tokens`.

### Restoring PostgreSQL State Before Schema Version 10

Rolling back PostgreSQL migration `0010` permanently deletes `trusted_issuer` rows, mutual TLS and `federated_jwt` clients, `token_exchange` and `jwt_bearer` grants, and lifecycle metadata. Always restore from a pre-migration `pg_dump` backup created per [Backing Up and Restoring PostgreSQL State](backup-and-restore.md) before downgrading to an earlier `persica` binary.
