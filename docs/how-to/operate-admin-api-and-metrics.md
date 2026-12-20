# Operate the Administrative API and Prometheus Metrics

This guide shows how to enable the isolated `[admin]` listener, provision a mode-`0600` bearer token verifier, manage clients and principals at runtime over HTTP/JSON or optional unary gRPC, query audit logs, scrape Prometheus metrics, and roll back administrative changes. The `[admin]` listener stays disabled until your TOML configuration defines an `[admin]` table, and unary gRPC stays disabled until you also set `admin.grpc_enabled = true`.

## Provision the Administrative Bearer Token

Generate a high-entropy random token and store only its canonical SHA-256 verifier on disk at mode `0600`.

1. Generate a 256-bit administrative bearer token and write its mode-`0600` `sha256$<base64url>` verifier file offline with `persica keygen`:

```sh
persica keygen --kind token --out /etc/persica/admin-token.sha256
```

Save the single-display `"token"` value from the JSON output into your secret manager, because `persica keygen` writes only the `sha256$` verifier to disk.

2. Bind `[admin]` to loopback or a private management interface in your TOML configuration:

```toml
[admin]
listen = "127.0.0.1:8443"
token_verifier = "/etc/persica/admin-token.sha256"
accept_fixture_token = false
```

Never bind `admin.listen` to an internet-facing interface, and never enable `admin.accept_fixture_token` outside local development.

## Manage Clients and Principals Without Redeploying

Every `/admin/v1/*` request requires TLS 1.3 with ALPN `h2`, an `Authorization: Bearer <token>` header, and `Content-Type: application/json` for `POST` and `PUT` bodies. All responses omit CORS headers and include `Cache-Control: no-store`.

1. Register a new client at runtime:

```sh
curl -fsS --http2 --cacert <ca-cert> \
  -H "Authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"identifier":"app-2","client_type":"native","redirect_uris":["http://127.0.0.1:5180/callback"],"scopes":["openid","profile","orders:read"],"audience":["https://api.example.test"]}' \
  https://127.0.0.1:8443/admin/v1/clients
```

Creating or deleting a client refreshes `scopes_supported` in `/.well-known/openid-configuration` atomically without restarting the server.

2. Register a new principal with an Argon2id PHC verifier:

```sh
curl -fsS --http2 --cacert <ca-cert> \
  -H "Authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"subject":"alice-sub","name":"alice","verifier":"$argon2id$...","display_name":"Alice","email":"alice@example.test","email_verified":true}' \
  https://127.0.0.1:8443/admin/v1/principals
```

Responses never echo client secret verifiers or Argon2id credential hashes. In PostgreSQL mode, created clients and principals persist immediately across process restarts.

3. Reconcile clients and principals idempotently using `PUT /admin/v1/clients/{client_id}` and `PUT /admin/v1/principals/{principal_id}` (returning `201` on creation and `200` on update, preserving enrolled MFA factors and existing password verifiers when `verifier` is omitted on update), or drive both endpoints from a declarative TOML file with `persica reconcile --file <path> --admin-url <https://...> --admin-token-file <path> [--ca-bundle <path>] [--prune]`.

4. List entities in bounded keyset pages (`limit` 1 to 100, optional `after` cursor) or delete by identifier:

```sh
curl -fsS --http2 --cacert <ca-cert> \
  -H "Authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  "https://127.0.0.1:8443/admin/v1/clients?limit=50"
curl -fsS --http2 --cacert <ca-cert> -X DELETE \
  -H "Authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  https://127.0.0.1:8443/admin/v1/clients/app-2
```

## Query the Security Audit Trail

Query the append-only audit log in pages of 1 to 200 records. For each page, reuse the same filters and pass the returned cursor as `after_seq`. Sequence numbers can have gaps. An empty page ends the current scan. Monitor [audit sink failures](../reference/failure-analysis.md#detection-signals) separately.

```sh
curl -fsS --http2 --cacert <ca-cert> \
  -H "Authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  "https://127.0.0.1:8443/admin/v1/audit?event=signin_refused&limit=50"
curl -fsS --http2 --cacert <ca-cert> \
  -H "Authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  "https://127.0.0.1:8443/admin/v1/audit?event=signin_succeeded&after_seq=10&limit=50"
```

Supported query parameters are `limit`, `after_seq`, `event`, `since_ms`, and `until_ms`. Unknown parameters, unrecognized event names, or inverted time ranges return HTTP `400`. See [Domain Model](../architecture/domain-model.md) for the complete catalog of audit event names.

## Enable and Call the Optional Administrative gRPC API

You can expose strongly typed unary gRPC on the same `[admin]` TLS 1.3 and HTTP/2 listener while keeping `/admin/v1/*` and `/metrics` active. Because server reflection is disabled by design, pass the committed zero-import schemas in [admin.proto](../../proto/persica/admin/v1/admin.proto) and [health.proto](../../proto/grpc/health/v1/health.proto) directly to `grpcurl`.

1. Enable `grpc_enabled = true` inside `[admin]` and restart `persica`:

```toml
[admin]
listen = "127.0.0.1:8443"
token_verifier = "/etc/persica/admin-token.sha256"
accept_fixture_token = false
grpc_enabled = true
```

Confirm that the `"listening"` JSON startup record reports `"admin_grpc":true`.

2. Verify authenticated server readiness through `grpc.health.v1.Health/Check`:

```sh
grpcurl -cacert <ca-cert> \
  -proto proto/grpc/health/v1/health.proto \
  -H "authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  -d '{"service":"persica.admin.v1.AdminService"}' \
  127.0.0.1:8443 grpc.health.v1.Health/Check
```

3. Call `persica.admin.v1.AdminService` unary RPCs with the same administrative Bearer token:

```sh
grpcurl -cacert <ca-cert> \
  -proto proto/persica/admin/v1/admin.proto \
  -H "authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  -d '{"limit":50}' \
  127.0.0.1:8443 persica.admin.v1.AdminService/ListClients
grpcurl -cacert <ca-cert> \
  -proto proto/persica/admin/v1/admin.proto \
  -H "authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  -d '{}' \
  127.0.0.1:8443 persica.admin.v1.AdminService/ListKeys
```

Every RPC enforces the same rate limits, constant-time Bearer authentication, strict unknown-field refusal, and non-secret response guarantees as `/admin/v1/*`. Consult [HTTP Endpoints Reference](../reference/http-endpoints.md#optional-administrative-grpc-surface) for framing, timeout, and status-code rules.

## Scrape Prometheus Metrics Over TLS 1.3 and HTTP/2

The `[admin]` listener exposes Prometheus text exposition format `0.0.4` at `GET /metrics` under the same Bearer token authentication as `/admin/v1/*`. Every metric label uses a closed set of values so that scrape cardinality stays bounded.

1. Verify the endpoint directly with `curl`:

```sh
curl -fsS --http2 --cacert <ca-cert> \
  -H "Authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  https://127.0.0.1:8443/metrics
```

2. Configure Prometheus to scrape the isolated listener over HTTP/2 and TLS 1.3:

```yaml
scrape_configs:
  - job_name: persica
    scheme: https
    metrics_path: /metrics
    enable_http2: true
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/persica-admin-token
    tls_config:
      ca_file: /etc/prometheus/certs/persica-ca.pem
    static_configs:
      - targets: ["127.0.0.1:8443"]
```

Alert on `persica_ready == 0`, spikes in `persica_auth_attempts_total{outcome="locked"}`, increases in `persica_rate_limited_total`, non-`ok` `persica_grpc_requests_total` rates or elevated `persica_grpc_request_duration_seconds` latency when gRPC is enabled, rising `persica_telemetry_dropped_spans_total` when `[telemetry]` is enabled, and any non-zero `persica_audit_sink_errors_total`. Consult [HTTP Endpoints Reference](../reference/http-endpoints.md) for the complete list of published metric families.

## Disable or Roll Back Administrative Access

Choose the narrowest step that restores the required access boundary:

1. To disable unary gRPC while keeping `/admin/v1/*` and `/metrics` active, set `admin.grpc_enabled = false` (or remove the key) in configuration and restart `persica`.
2. To revoke or rotate an administrative bearer token without dropping connections, replace `admin.token_verifier` with a newly generated mode-`0600` verifier file (`persica keygen --kind token --out <path>`) and send Unix `SIGHUP` (`kill -HUP <persica-pid>`). Confirm that `"reloaded administrative token verifier"` appears in logs and `admin_token_verifier_reloaded` appears in `/admin/v1/audit`.
3. To disable `/admin/v1/*`, unary gRPC, and `/metrics` completely, remove the `[admin]` table from configuration and restart `persica`. Existing clients, principals, and audit records stored in PostgreSQL remain intact.
4. To undo an unintended runtime client or principal creation, call `DELETE /admin/v1/clients/{client_id}` (or `persica.admin.v1.AdminService/DeleteClient`) or `DELETE /admin/v1/principals/{principal_id}` (or `persica.admin.v1.AdminService/DeletePrincipal`). That removal emits `admin_client_deleted` or `admin_principal_deleted` and updates discovery metadata immediately.
