# Diagnose and Adjust Request Limits

An HTTP `429` response can mean a sign-in lockout, a busy password checker, or too many requests from one network peer. Check `Retry-After` before retrying. Identify the cause before raising a limit or clearing a lockout.

## Identify the Limit

Use the [audit log and metrics](operate-admin-api-and-metrics.md) for the affected time and replica.

For sign-in attempts, check `persica_auth_attempts_total` alongside the audit event.

- `attempt_limited` with `outcome="locked"` means the submitted name is locked.
- `credential_check_busy` with `outcome="busy"` means the password checker has no capacity.

For `rate_limited`, check `persica_rate_limited_total`. The peer reached the limit on the public or administrative listener.

Persica can combine repeated rate-limit events for the same peer into one audit write. Use the counter to measure refusals. If the checker is busy, reduce concurrent work before adjusting capacity.

## Observe and Clear Active Lockouts

Confirm the user's identity through your recovery process first. Use the sign-in name, which can differ from the principal subject. With your [administrative curl configuration](operate-admin-api-and-metrics.md#connect-to-the-administrative-listener), replace `alice` with the confirmed sign-in name.

```sh
curl -q --config admin.curl --include --request DELETE \
  https://localhost:8443/admin/v1/lockouts/alice
```

Expect `204`, including when there was no active lockout. Check for `admin_lockout_cleared` and have the user sign in again. For a name that cannot appear in a raw REST path segment, use the `ClearLockout` method in the [administrative gRPC service](../../proto/persica/admin/v1/admin.proto).

## Adjust the Sign-In Policy

Persica counts attempts for the submitted name before account lookup. These example settings allow five attempts in one minute. After five unsuccessful attempts, the next attempt within the lockout period receives `429`. Attempts during lockout leave the deadline unchanged. A successful sign-in normally clears the count.

```toml
[lockout]
max_attempts = 5
window_seconds = 60
lockout_seconds = 300
```

PostgreSQL replicas share the attempt windows. [Restarting the process](../reference/state-and-reloads.md) preserves those rows. Apply the same policy on all replicas.

## Adjust the Peer Limits

Count requests per accepted socket address on each process. IPv4 uses the exact address and IPv6 uses the `/64` prefix. A reverse proxy can concentrate many users into one bucket. Persica ignores `X-Forwarded-For`.

```toml
[rate_limit]
public_requests_per_minute = 600
admin_requests_per_minute = 120
```

The public limit covers protocol requests. Discovery, JWKS, health checks, and static assets are exempt. Include administrative requests, gRPC calls, and metrics scrapes when sizing the separate administrative limit. For an authenticated client's token quota, see `tokens_per_minute` in [Server Configuration](../reference/configuration.md).

## Apply and Check the Change

Edit the relevant table once. Restart each replica, check `/readyz` directly, and compare the affected counter with normal traffic. Restore the previous values and restart if the change blocks expected requests. Clear a specific lockout only when appropriate.
