# Logs, Metrics, and Traces

Start with the signal that answers your question.

- **Did the process start with the expected settings?** Check [process logs](#startup-and-migration-log-records) and [probe readiness](cli.md#probe-the-local-server).
- **What happened to a request?** Compare [audit records](#security-audit-events) and [server spans](#opentelemetry-traces).
- **Which replica is affected?** Check [Prometheus metrics](#prometheus-metrics) from each process and [diagnose the failure](failure-analysis.md).

## Startup and Migration Log Records

`persica serve` and `persica migrate` write one JSON object per line to standard output. Look for `fields.message` in lifecycle records. A [command error](cli.md#output-and-exit-status) goes to standard error.

### Listening Addresses and Startup Settings

In the `listening` record, inspect these entries under `fields`.

- **Addresses.** `address` is the bound public socket, including the assigned port if you requested port `0`. With an administrative listener, `admin_address` gives its socket and `admin_grpc` reports whether gRPC is enabled. `mtls_address` is empty without a mutual TLS listener.
- **Identity.** `issuer` gives the exact issuer string. `key` identifies the active signing key at startup. For the current publication, [read the signing keys](admin-api.md#signing-keys).
- **Registrations.** `clients` and `accounts` count entries in the startup configuration. A database can contain other entries. Use [list operations](admin-api.md#list-cursors) to inspect the live registry.
- **Storage.** `store` is `memory` or `postgres`.
- **Transport.** `alpn` is `h2`, `tls` is `TLS1.3`, and `tls_mode` is `files`, `internal`, or `acme`. `ca_certificate` gives the public CA certificate path in internal mode and an empty string otherwise.

For example, filter a saved JSON log to compare the configured identity with the actual listener.

```sh
jq 'select(.fields.message == "listening")
    | .fields | {address, issuer, key, store}' server.log
```

### Migration, Reload, and Shutdown

The `migrated` record gives the bound `issuer`, the resulting `schema_version`, and the number of embedded migrations in `total_migrations`. The count in `newly_applied` is zero when the database is up to date.

On Unix, check the result of each [reload](state-and-reloads.md#what-sighup-changes) separately. Success messages depend on the enabled components.

- `reloaded signing keys` includes `kid` and `alg`.
- `reloaded transport certificate` includes `fingerprint` and `not_after_ms`.
- `reloaded administrative token verifier` and `reloaded mutual TLS trust bundles` apply to the corresponding listeners.

Check warnings and the live state after a partial reload. On graceful shutdown, `stopped` includes the public `address`.

## Security Audit Events

Look for `fields.event` in structured output. For example, `signin_refused` records a refusal and `attempt_limited` identifies a lockout. Persisted [audit records](admin-api.md#audit-records) have their own sequence numbers and query filters.

When a handler persists a trail, it emits the events first. If the write fails, the process logs `failed to persist security audit trail` with `capability` set to `audit_sink` and the number of affected `events`. The protocol result stands. Preserve structured output separately from the database.

Repeated peer rate limits can share one audit write. A difference between event counters and stored rows alone cannot tell you whether a write failed.

## Prometheus Metrics

[Scrape `GET /metrics`](../how-to/operate-admin-api-and-metrics.md#collect-prometheus-metrics) on the administrative listener with its bearer token. That token also authorizes administrative changes. The response uses Prometheus text format `0.0.4`.

Every process reports its own values. Counters reset on restart. The `surface` label is `public` for both public and mutual TLS traffic and `admin` for administrative traffic. [Route labels](../../crates/persica-server/src/metrics.rs) use fixed names such as `token` or `admin_client`. They omit raw paths, client IDs, and principal names.

### Readiness and Connection Gauges

- `persica_ready` reports `1` for ready and `0` for unready. It starts with the signing check. A readiness probe updates it, including the store check when configured. **Scraping metrics does not run a probe.**
- `persica_active_connections` counts open connections by `surface`, including handshakes.
- `persica_signing_keys_published` counts verification keys in the local publication. Compare the actual [public keys](http-endpoints.md#public-key-set-endpoint) across replicas to confirm agreement.
- `persica_tls_certificate_not_after_timestamp_seconds` gives the active leaf certificate expiry in Unix seconds.

### Requests and Latency

- `persica_http_requests_total` counts requests by `surface`, `route`, and `status_class` (`2xx` through `5xx`). Most series first appear when a request matches.
- `persica_grpc_requests_total` counts unary calls by `method` and `code`. An unrecognized method uses `unknown`.
- `persica_http_request_duration_seconds` groups durations by `surface`. The separate `persica_grpc_request_duration_seconds` histogram aggregates unary calls across methods.

Both histograms have `_sum`, `_count`, and cumulative `_bucket` series. The `le` upper bounds in seconds are `0.001`, `0.005`, `0.01`, `0.025`, `0.05`, `0.1`, `0.25`, `0.5`, `1`, `5`, and `+Inf`.

### Authentication and Audit Counters

- `persica_auth_attempts_total` counts sign-in outcomes. The `outcome` label is `succeeded`, `refused`, `locked`, or `busy`.
- `persica_tokens_issued_total` groups token events by `kind`. The `access` and `id` series count issuance events. The `refresh` series counts refresh token rotations.
- `persica_rate_limited_total` counts peer rate refusals by `surface`. For other causes of HTTP `429`, see [request limits](../how-to/configure-lockout-and-rate-limits.md).
- `persica_audit_events_total` counts events by `event`, including repeated peer rate limits.
- `persica_audit_sink_errors_total` counts failed writes. A single write can contain several events.

### Reload and Export Counters

- `persica_tls_certificate_reloads_total` counts successful live transport certificate reloads.
- `persica_mtls_trust_bundle_reloads_total` counts trust bundle reload attempts by `outcome` (`succeeded` or `failed`).
- `persica_telemetry_dropped_spans_total` counts spans lost to a full queue or an export failure.

## OpenTelemetry Traces

[Trace export](configuration.md#trace-export) is optional. A single valid version `00` `traceparent` header supplies the trace and parent span IDs. With no valid parent, the server starts a new trace.

Server spans include `persica.surface`. HTTP spans carry `http.request.method`, `http.route`, and `http.response.status_code`. The exporter marks HTTP `5xx` responses as errors. Administrative gRPC spans carry `rpc.service`, `rpc.method`, and `rpc.grpc.status_code`. Codes `4`, `12`, `13`, and `14` set the error status.

The exporter uses fixed method and route labels. It omits credentials, request bodies, raw URLs, and cookies. A request can finish even if the collector never receives its span. Check the dropped span counter and collector logs when investigating missing traces.
