# Manage Registrations and Read Audit Events

Use the administrative listener to change clients and principals, query the audit log, and collect metrics. It has a separate address from the public issuer. Keep it on loopback or a private management network.

The commands below use a disposable in-memory server. On a server with PostgreSQL, changes to registrations persist across restarts. To manage several registrations from a file, use [declarative reconciliation](../reference/configuration.md#declarative-reconciliation).

## Start a Local Trial

Open a [development shell](../../CONTRIBUTING.md#development-environment) at the repository root with ports `8080` and `8443` free. Use the same shell for this exercise. These commands create an owner-only directory and save the one-time token without displaying it.

```sh
cargo build --locked -p persica-server
persica="$PWD/target/debug/persica"
umask 077
trial=$(mktemp -d)
"$persica" init --dir "$trial" --issuer https://localhost:8080 --tls internal \
  | jq -er .admin.token > "$trial/admin.token"
```

To [try gRPC](#check-grpc-health), set `grpc_enabled = true` in the generated `[admin]` table before starting the server. The examples below use HTTP and JSON unless you choose the gRPC check.

```sh
"$persica" serve --config "$trial/persica.toml" > "$trial/server.log" &
server_pid=$!
```

Wait for the `listening` entry in `"$trial/server.log"`. Define a function for this shell so that `curl` reads the token from the file and verifies the server certificate. The function uses [curl variables](https://curl.se/docs/manpage.html#--variable) from curl 8.3 or later.

```sh
admin=https://localhost:8443
ca="$trial/tls/ca-cert.pem"
token_file="$trial/admin.token"

persica_admin() {
  curl -fsS --http2 --cacert "$ca" \
    --variable "token@$token_file" \
    --expand-header 'Authorization: Bearer {{token:trim}}' "$@"
}
```

For an existing deployment, substitute the administrative URL, CA file, and path to the raw token. The `admin.token_verifier` file on the server contains a hash. It cannot authenticate a request.

## Register Clients and Principals

On the disposable server, create two public web clients. This gives you two registrations to page through.

```sh
for id in catalog orders; do
  jq -n --arg id "$id" '{
    identifier: $id,
    client_type: "web",
    redirect_uris: ["https://" + $id + ".example.test/callback"],
    scopes: ["openid", "profile"],
    audience: ["https://api.example.test"]
  }' | persica_admin --json @- "$admin/admin/v1/clients" | jq .identifier
done
```

Expect `catalog` and `orders`. A POST creates a new entry and returns HTTP `201`. A duplicate identifier returns `409`. Use `PUT /admin/v1/clients/{client_id}` to replace a registration. Send the full desired entry. Persica refreshes discovery when the supported scopes change.

To create a principal, send the verifier text in the JSON body. This differs from a TOML registration, which names a verifier file. For the trial, use a random password and discard it.

```sh
openssl rand -base64 32 | "$persica" hash-password --out "$trial/user.phc"
jq -n --rawfile hash "$trial/user.phc" '{
  subject: "alice-sub",
  name: "alice",
  verifier: ($hash | rtrimstr("\n"))
}' | persica_admin --json @- "$admin/admin/v1/principals" | jq .subject
```

Expect `alice-sub`. To update the account, use `PUT /admin/v1/principals/alice-sub`. Omitting `verifier` on update preserves the existing password. Enrolled factors remain in place.

## Page Through Clients

Request one client at a time to see how pagination works. Client, principal, and trusted issuer lists accept `limit` from 1 through 200 and default to 50.

```sh
clients="$admin/admin/v1/clients"
first=$(persica_admin "$clients?limit=1")
printf '%s\n' "$first" | jq '{ids: [.clients[].identifier], next_cursor}'
```

The first page contains `catalog` and `"next_cursor":"catalog"`. Pass the cursor as `after`, URL-encoded.

```sh
cursor=$(printf '%s\n' "$first" | jq -er .next_cursor)
persica_admin --get --data-urlencode "after=$cursor" "$clients?limit=1" \
  | jq '.clients[].identifier'
```

The second page contains `orders`. Continue while the response contains `next_cursor`. A full page can lead to a final empty page.

## Query the Security Audit Trail

Use `after_seq` for audit records. Keep the same `event` and any `since_ms` and `until_ms` filters across pages. Sequence numbers can have gaps. Use the returned number unchanged.

```sh
events="$admin/admin/v1/audit?event=admin_client_registered&limit=1"
first=$(persica_admin "$events")
printf '%s\n' "$first" | jq .
```

Check that `records[0].fields.client` is `catalog`. If the response includes `next_cursor`, request the next page.

```sh
cursor=$(printf '%s\n' "$first" | jq -er .next_cursor)
persica_admin "$events&after_seq=$cursor" | jq .
```

Expect an `admin_client_registered` event for `orders`. The principal registration falls outside this filter. Stop when no cursor remains. For missing events, check `persica_audit_sink_errors_total` and the [failure guide](../reference/failure-analysis.md).

## Check gRPC Health

If you enabled gRPC, confirm that the startup log includes `"admin_grpc":true`. From the repository root, run the authenticated health check.

```sh
PERSICA_ADMIN_TOKEN=$(cat "$token_file") grpcurl -cacert "$ca" \
  -proto proto/grpc/health/v1/health.proto \
  -expand-headers -H 'authorization: Bearer ${PERSICA_ADMIN_TOKEN}' \
  -d '{"service":"persica.admin.v1.AdminService"}' \
  localhost:8443 grpc.health.v1.Health/Check
```

Expect `SERVING`. For administrative calls, use the [service definition](../../proto/persica/admin/v1/admin.proto) and [list of methods](../reference/http-endpoints.md#optional-administrative-grpc-surface). To disable gRPC, remove `grpc_enabled` from the configuration and restart the server.

## Collect Prometheus Metrics

Readiness and request counters are available through the same administrative listener.

```sh
persica_admin "$admin/metrics" | grep '^persica_ready '
```

Expect `persica_ready 1`. For Prometheus on the same host, adapt the following scrape job. Supply the CA and raw token as files that only the intended processes can read. The token grants administrative access. Protect the Prometheus host accordingly.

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
      min_version: TLS13
      ca_file: /etc/prometheus/certs/persica-ca.pem
    static_configs:
      - targets: ["localhost:8443"]
```

Check the [metric families](../reference/http-endpoints.md#published-prometheus-metric-families) for sign-in lockouts, rate limits, audit sink failures, and gRPC errors.

## End the Trial

Stop the background server. Remove only the temporary directory that you created at the start. Close the development shell to restore the previous file creation mask.

```sh
kill -TERM "$server_pid"
wait "$server_pid"
rm -r -- "${trial:?}"
```

On a persistent deployment, review [the administrative endpoints](../reference/http-endpoints.md#isolated-administrative-and-metrics-listener) before deleting a registration. A restart preserves stored changes. To rotate the administrative token, [replace the verifier](manage-keys-and-tls.md#provisioning-signing-keys-and-secrets) and update all consumers, including Prometheus. Removing the `[admin]` table and restarting disables HTTP administration, gRPC, and metrics.
