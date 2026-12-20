# Configure Lockout Policy and Per-Peer Rate Limits

This guide shows how to tune, observe, clear, and roll back sign-in lockout thresholds and per-peer HTTP rate limits in `persica`. Both controls are active by default and accept explicit tuning in your TOML configuration file. Clearing active lockouts or scraping metrics also requires an enabled `[admin]` listener.

## Sign-In Lockout Policy

The sign-in endpoint (`POST /oauth2/authorize`) counts failed authentication attempts per submitted principal name before looking up the account. Counting before account lookup ensures that unknown names and registered principals observe identical lockout timing and responses, preventing account enumeration.

Add an optional `[lockout]` table to your configuration file to override the defaults (`max_attempts = 5`, `window_seconds = 60`, and `lockout_seconds = 300`):

```toml
[lockout]
max_attempts = 5
window_seconds = 60
lockout_seconds = 300
```

Consult [Configuration Reference](../reference/configuration.md) for the permitted range and startup validation rules of every `[lockout]` field.

While a principal name is locked out, `POST /oauth2/authorize` returns HTTP `429 Too Many Requests` with a `Retry-After` header and records an `attempt_limited` audit event. Refused attempts during an active lockout do not extend `locked_until`, and a successful sign-in clears the counter for that principal name.

In PostgreSQL mode, lockout counters and `locked_until` deadlines persist in the `attempt_window` table across server restarts and multiple replicas sharing one database.

## Per-Peer HTTP Rate Limits

The server enforces a bounded fixed-window per-peer-IP rate limiter on every non-cached public route (`/oauth2/par`, `/oauth2/authorize`, `/oauth2/token`, `/oauth2/revoke`, `/oauth2/introspect`, `/oauth2/userinfo`, `/oauth2/session/end`, `/oauth2/totp/*`, and `/oauth2/webauthn/*`) and on the administrative listener (`/admin/v1/*` and `/metrics`).

Cached read-only endpoints (`/healthz`, `/readyz`, `/oauth2/jwks`, `/.well-known/oauth-authorization-server`, and `/.well-known/openid-configuration`) remain exempt so that orchestrator probes and JWKS caches do not trip per-peer ceilings.

Add an optional `[rate_limit]` table to override the defaults (`public_requests_per_minute = 600` and `admin_requests_per_minute = 120`):

```toml
[rate_limit]
public_requests_per_minute = 600
admin_requests_per_minute = 120
```

Consult [Configuration Reference](../reference/configuration.md) for permitted `[rate_limit]` bounds.

The rate limiter keys exclusively on the accepted socket IP address (exact `/32` for IPv4 and `/64` prefix for IPv6) and ignores untrusted forwarding headers such as `X-Forwarded-For`. It partitions tracked memory across 64 shards capped at 256 buckets per shard (`16,384` buckets total). Under distributed floods, the limiter evicts the oldest non-limited bucket in the target shard so that active abusers remain throttled. Exceeding a ceiling returns HTTP `429 Too Many Requests` with `Retry-After`, `Cache-Control: no-store`, and a `rate_limited` audit event.

## Observe and Clear Active Lockouts

Monitor lockout and rate-limit activity through two surfaces:

1. **Audit trail:** Query `GET /admin/v1/audit?event=attempt_limited` or `GET /admin/v1/audit?event=rate_limited` on the administrative listener, or filter structured JSON output for `"event":"attempt_limited"` and `"event":"rate_limited"`.
2. **Prometheus metrics:** Scrape `GET /metrics` on the administrative listener and alert on `persica_auth_attempts_total{outcome="locked"}` and `persica_rate_limited_total{surface="public"}`.

To clear an active sign-in lockout for a principal without waiting for `lockout_seconds` to expire, send an authenticated `DELETE` request to the administrative listener:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <admin-token>' \
  -X DELETE \
  https://127.0.0.1:8443/admin/v1/lockouts/demo
```

This command clears only the attempt window for the named principal and records an `admin_lockout_cleared` audit event.

## Roll Back Configuration Changes

To revert custom lockout or rate-limit thresholds to the built-in defaults:

1. Remove the `[lockout]` or `[rate_limit]` table from your TOML configuration file, or restore the previous values.
2. Restart `persica serve --config <path>`.
3. Verify that `GET /readyz` returns HTTP `200`.
4. Clear any mistakenly locked principal through `DELETE /admin/v1/lockouts/<principal_name>`.
