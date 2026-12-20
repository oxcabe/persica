# Manage Registrations and Read Audit Events

Register clients and principals on a running issuer, then [confirm the client registrations in the audit log](#query-the-security-audit-trail). To monitor an existing deployment, [check gRPC health](#check-grpc-health) or [collect metrics](#collect-prometheus-metrics).

## Connect to the Administrative Listener

Find `admin.listen` in `persica.toml`. This listener has a separate address from the public issuer. Keep it on loopback or a private management network. The examples use `https://localhost:8443`. For a test issuer, [start Persica with a local certificate authority](manage-keys-and-tls.md#start-with-a-local-ca).

Use curl 8.3 or later with HTTP/2 and TLS 1.3 support. The [development shell](../../CONTRIBUTING.md#development-environment) includes curl, OpenSSL, `grpcurl`, and `promtool`. Prepare a private working directory outside the repository (mode `0700`).

- Save the raw administrative token from `persica init` or your secret manager as `admin.token` (mode `0600`). The server stores only a hash in the file specified by `admin.token_verifier`. You cannot authenticate with that hash.
- Save the certificate authority (CA) certificate as `ca-cert.pem`. For internal TLS, copy only `tls/ca-cert.pem` from the deployment directory.
- Save the following options as `admin.curl`. The [curl variable](https://curl.se/docs/manpage.html#--variable) reads the token from disk. **Use this file only with the trusted administrative address.** It sends the token with every request.

```text
silent
show-error
fail-with-body
http2
proto = "=https"
noproxy = "*"
cacert = "ca-cert.pem"
variable = "token@admin.token"
expand-header = "Authorization: Bearer {{token:trim}}"
```

Run the commands from that directory. The `-q` option skips your default curl configuration. Check your connection by listing clients.

```sh
curl -q --config admin.curl https://localhost:8443/admin/v1/clients
```

A new issuer returns `{"clients":[]}`. If you receive HTTP `401`, check that `admin.token` contains the current raw token without a `Bearer` prefix.

## Register Clients and Principals

Use the example registrations only on a test issuer. Changes take effect immediately and persist across restarts with PostgreSQL. To manage multiple registrations from a file, use [declarative reconciliation](../reference/configuration.md#declarative-reconciliation).

### Add Two Web Clients

Register the catalog application with its exact callback URL. Use `--json` to send a POST request and `--include` to see the HTTP status and headers.

```sh
curl -q --config admin.curl --include \
  --json '{
    "identifier": "catalog",
    "client_type": "web",
    "redirect_uris": ["https://catalog.example.test/callback"],
    "scopes": ["openid", "profile"],
    "audience": ["https://api.example.test"]
  }' https://localhost:8443/admin/v1/clients
```

HTTP `201` confirms that Persica created the client. Check the callback URL and verify that the client is public and active, as in this response excerpt.

```json
{
  "identifier": "catalog",
  "redirect_uris": ["https://catalog.example.test/callback"],
  "confidential": false,
  "status": "active"
}
```

Register the orders application under its own identifier and callback URL.

```sh
curl -q --config admin.curl --include \
  --json '{
    "identifier": "orders",
    "client_type": "web",
    "redirect_uris": ["https://orders.example.test/callback"],
    "scopes": ["openid", "profile"],
    "audience": ["https://api.example.test"]
  }' https://localhost:8443/admin/v1/clients
```

Check for HTTP `201` and `"identifier":"orders"`. You can now [list the registrations](#page-through-clients) or [find both audit events](#query-the-security-audit-trail).

If registration fails with HTTP `409` and `{"error":"already_exists"}`, inspect the existing client. For example, look up `catalog` by its identifier.

```sh
curl -q --config admin.curl https://localhost:8443/admin/v1/clients/catalog
```

To replace `catalog`, send the full registration to `PUT /admin/v1/clients/catalog`. Edit the original request body because the response includes read-only fields such as `confidential` and `auth_method`. Persica updates discovery when the supported scopes change.

Deleting a client revokes its active grants. Review the [registration operations](../reference/admin-api.md#registration-operations) before deleting a registration. If a request fails, [check which changes took effect](../reference/admin-api.md#partial-writes-and-retries) before retrying.

### Create a Principal

Save the [Argon2id password verifier](manage-keys-and-tls.md#create-a-password-verifier) in `alice.phc` (mode `0600`). If you only need to test registration, this command generates a random password and discards it.

```sh
openssl rand -base64 32 | persica hash-password --out alice.phc
```

Use `alice-sub` as the stable subject and `alice` as the sign-in name. The TOML configuration takes a file path. The API requires the verifier text, so use `--expand-json` to insert the contents of `alice.phc` without the trailing newline.

```sh
curl -q --config admin.curl --include \
  --variable hash@alice.phc \
  --expand-json '{
    "subject": "alice-sub",
    "name": "alice",
    "verifier": "{{hash:trim}}"
  }' https://localhost:8443/admin/v1/principals
```

The HTTP `201` response omits the verifier.

```json
{"subject":"alice-sub","name":"alice","email_verified":false}
```

To add a display name to this account, send the complete profile. Omit `verifier` to keep the current password. Persica preserves enrolled passkeys and time-based one-time passwords.

```sh
curl -q --config admin.curl --include --request PUT \
  --json '{"name":"alice","display_name":"Alice Example"}' \
  https://localhost:8443/admin/v1/principals/alice-sub
```

Check for HTTP `200` and `"display_name":"Alice Example"`.

## Page Through Clients

To inspect one client at a time, request a page with `limit=1`. Client, principal, and trusted issuer lists accept limits from 1 to 200 and default to 50.

```sh
curl -q --config admin.curl 'https://localhost:8443/admin/v1/clients?limit=1'
```

With only the two example clients, the first page contains `catalog`. This excerpt shows the client identifier and the cursor.

```json
{"clients":[{"identifier":"catalog"}],"next_cursor":"catalog"}
```

Pass the `next_cursor` value as `after`. Let curl encode the value.

```sh
curl -q --config admin.curl --get --data-urlencode 'after=catalog' \
  'https://localhost:8443/admin/v1/clients?limit=1'
```

The second page contains `orders` and `"next_cursor":"orders"`. A full page can include a cursor even when the list has no more entries. Repeat the request with `after=orders` to get `{"clients":[]}`. Stop when the response omits `next_cursor`.

## Query the Security Audit Trail

To confirm that Persica recorded both client registrations, filter by `admin_client_registered`. The filter excludes the principal account changes. Request one matching event at a time.

```sh
curl -q --config admin.curl \
  'https://localhost:8443/admin/v1/audit?event=admin_client_registered&limit=1'
```

On a fresh issuer, the first record identifies `catalog`. The registration of `orders` also matches, so the response includes `next_cursor`. Sequence numbers and timestamps can differ on your issuer.

```json
{
  "records": [{
    "seq": 1,
    "recorded_at_ms": 1797805658845,
    "event": "admin_client_registered",
    "fields": {"client": "catalog"}
  }],
  "next_cursor": 1
}
```

Pass the exact integer from `next_cursor` as `after_seq`. Sequence numbers can have gaps. Keep the same `event` filter and any `since_ms` and `until_ms` time bounds.

```sh
curl -q --config admin.curl \
  'https://localhost:8443/admin/v1/audit?event=admin_client_registered&limit=1&after_seq=1'
```

The second response confirms the registration of `orders`. It has no cursor because no other records match.

```json
{
  "records": [{
    "seq": 2,
    "recorded_at_ms": 1797805666288,
    "event": "admin_client_registered",
    "fields": {"client": "orders"}
  }]
}
```

If an expected event is missing, check the filters and look for an increase in `persica_audit_sink_errors_total`. See the [failure guide](../reference/failure-analysis.md) for recovery steps.

## Check gRPC Health

Check the startup log for `"admin_grpc":true`. To enable gRPC, set `grpc_enabled = true` in the `[admin]` table and restart Persica. A restart clears in-memory registrations.

Copy [health.proto](../../proto/grpc/health/v1/health.proto) to the working directory. With shell tracing off, run the authenticated check. The token is available to `grpcurl` through its environment for this command only.

```sh
PERSICA_ADMIN_TOKEN=$(cat admin.token) grpcurl -cacert ca-cert.pem \
  -proto health.proto -expand-headers \
  -H 'authorization: Bearer ${PERSICA_ADMIN_TOKEN}' \
  -d '{"service":"persica.admin.v1.AdminService"}' \
  localhost:8443 grpc.health.v1.Health/Check
```

A ready service returns `{"status":"SERVING"}`. For other calls, see the [service definition](../../proto/persica/admin/v1/admin.proto) and [list of methods](../reference/admin-api.md#grpc-transport). To disable gRPC, remove `grpc_enabled` and restart Persica.

## Collect Prometheus Metrics

Check readiness on the administrative listener.

```sh
curl -q --config admin.curl https://localhost:8443/metrics | grep '^persica_ready '
```

Expect `persica_ready 1` when the issuer is ready. To run Prometheus on the same host, give its service account copies of `admin.token` and `ca-cert.pem` at the paths below. **The token also authorizes administrative changes.** Make the Prometheus account the owner of its copy of `admin.token` and set mode `0600`.

Add the job to `scrape_configs` in `prometheus.yml`. If the file already has a `scrape_configs` list, append only the `persica` entry.

```yaml
scrape_configs:
  - job_name: persica
    scheme: https
    metrics_path: /metrics
    enable_http2: true
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/admin.token
    tls_config:
      min_version: TLS13
      ca_file: /etc/prometheus/certs/ca-cert.pem
    static_configs:
      - targets: ["localhost:8443"]
```

Run `promtool check config prometheus.yml`. If the check succeeds, reload Prometheus. After the first scrape, query `up{job="persica"}` and `persica_ready{job="persica"}`. A value of `1` for both confirms that Prometheus can collect metrics and Persica is ready.

Use the [metric families](../reference/observability.md#prometheus-metrics) to monitor sign-in lockouts, rate limits, audit write failures, and gRPC errors.

When you [rotate the administrative token](manage-keys-and-tls.md#replace-the-administrative-token), update Prometheus and every other caller. Removing the `[admin]` table and restarting Persica disables HTTP administration, gRPC, and metrics.
