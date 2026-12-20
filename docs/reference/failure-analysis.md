# Diagnose a Failing Replica

Check `GET /healthz` and `GET /readyz` directly on each replica. Liveness reports that the process can respond. Readiness also checks signing and, for PostgreSQL, access to the writable primary. Remove an unready replica from traffic while you diagnose it.

| Symptom | Start here |
| --- | --- |
| The process exits before `listening` | [Configuration](configuration.md) and [startup logs](observability.md#startup-and-migration-log-records) |
| `checks.store` is `unavailable` | [Database access](#database-access) |
| `checks.signing` is `unavailable` or the JWKS differs across replicas | [Signing keys](#signing-keys) |
| New connections fail before an HTTP response | [TLS certificates](#tls-certificates) |
| Valid requests expire unexpectedly on one host | [Clock skew](#clock-skew) |
| Requests return `429` | [Lockout and rate limits](../how-to/configure-lockout-and-rate-limits.md) |

## Database Access

When PostgreSQL is unreachable, a replica can return HTTP `200` on `/healthz` and `503` on `/readyz`.

```json
{"status":"unready","checks":{"signing":"ok","store":"unavailable"}}
```

Here `signing` reflects the last local snapshot. The replica cannot confirm the current publication. Check the store first if both checks fail.

### Expected Responses

- The readiness check has a two-second timeout. A connection in recovery or a read-only transaction fails the check. During a read-only transition, some reads can still succeed.
- Discovery and `/oauth2/jwks` return `503` if the replica cannot read the shared publication. Consumers with cached keys can still verify signatures offline.
- A storage failure during authorization, token processing, factor management, registration, or audit queries can produce `503` with an empty body. Do not treat this as a user refusal. Before retrying a write, check whether it already took effect.
- A failed audit write after a protocol decision leaves the response unchanged. Look for `failed to persist security audit trail` and an increase in `persica_audit_sink_errors_total`. Preserve [structured output](observability.md#security-audit-events) to help investigate gaps.

### Restore Connectivity

1. Check the database endpoint, runtime login, and [role grants](../how-to/deploy-with-postgresql.md#grant-runtime-access). On Kubernetes, inspect `pg-tls-sidecar` logs and confirm that the certificate names match.
2. Check pool exhaustion, `acquire_timeout_seconds`, and `statement_timeout_seconds`. Search for `ephemeral store pruning pass failed` and recent `5xx` responses.
3. Restore a writable primary. Existing pools can recover without a restart. If you rebuilt the database, [compare it with the original](../how-to/backup-and-restore.md#check-the-restored-state).
4. Probe every replica again. Expect `"store":"ok"`, `"signing":"ok"`, HTTP `200`, and `persica_ready 1`. Verify an affected request before restoring traffic.

## Signing Keys

Compare `GET /admin/v1/keys` with `GET /oauth2/jwks` on each replica. The `persica_signing_keys_published` gauge gives a count. Equal counts can conceal different keys.

- **A local reload failed.** Check the warning for `signing key reload refused on SIGHUP`. A rejected proposal leaves the previous publication active. Correct the path, permissions, or key and submit the intended change once.
- **Another replica published a change.** A process that lacks the matching active or staged file cannot adopt the new state. Restore the exact file on that host. Retry `/readyz` and compare the public material. [Refresh any pod-local copies](../how-to/deploy-on-kubernetes.md#refresh-pod-credentials).
- **Retirement returned `409`.** Check `retire_at_ms` and clock synchronization. The [rotation guide](../how-to/rotate-signing-keys.md#recover-from-a-failed-change) covers retention, stale writes, and recovery after promotion.

### Suspected Key Compromise

A matching file and successful readiness probe cannot establish exclusive control of a private key. Activate the [key compromise response plan](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html#key-compromise-and-recovery). Isolate affected systems and coordinate with the parties that trust the key.

Routine promotion keeps the old public key available for verification. Persica enforces the retirement deadline. Arrange for affected verifiers to stop trusting the compromised key, including cached copies. Replace the signing material with a fresh ID from a trusted environment. Review grants and sessions, revoke affected access, and require fresh authentication as appropriate. [Grant revocation](../how-to/revoke-and-introspect-tokens.md) cannot update an offline verifier.

## TLS Certificates

If the client cannot complete TLS, check the certificate chain, hostnames, trust store, validity interval, and host time. Verify HTTP/2 negotiation over TLS 1.3. An existing connection can continue after expiry, so test a new connection.

For `files` mode, check that the server account can read the certificate and matching PKCS#8 private key. The key must have no group or world permissions. Both `0400` and `0600` work.

- **At startup**, an expired certificate or invalid pair prevents startup.
- **During reload**, a bad pair leaves the previous certificate in use. Look for `transport certificate reload refused on SIGHUP` or `400 invalid_tls_certificate` on `POST /admin/v1/tls/reload`. Check mutual TLS trust bundles if the response names them.

[Replace or renew the certificate](../how-to/manage-keys-and-tls.md) using the configured mode. Compare `GET /admin/v1/tls` on each replica with the expected fingerprint and expiry. Monitor `persica_tls_certificate_not_after_timestamp_seconds` early enough to complete renewal and rollout.

## Clock Skew

Compare the issuer hosts, PostgreSQL primary, and clients with a trusted time source. Persica evaluates token and session deadlines against the application clock. The database clock also matters for shared signing transitions. Inconsistent results between replicas can indicate skew.

| Affected operation | Clock ahead | Clock behind |
| --- | --- | --- |
| New JWT | Consumers can reject a future `iat`. | Less validity remains for consumers. |
| Existing codes and parked requests | Earlier expiry | Longer acceptance window |
| Sign-in lockout | Earlier release | Longer wait |
| Key retirement | Verification keys can disappear too early. | Retirement can take longer. |
| TLS certificate check | The leaf can appear expired. | A new leaf can appear premature. |

A forward jump can end existing sessions early. Extending a session after a backward jump preserves the later of its existing and proposed deadlines. A logout request can still use an expired ID token as a hint. Successful logout does not establish that the token remains usable for sign-in.

Look for clusters of `code_expired`, `refresh_token_expired`, or `userinfo_denied` events alongside host clock alerts. These events alone do not prove skew. An example warning threshold is a 500 ms host offset. This threshold is an operational choice, separate from [JWT time claim validation](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4).

Drain affected replicas and restore time synchronization before resuming issuance or key changes. Recheck deadlines, affected lockouts, and certificate validity. If necessary, obtain fresh tokens and [clear individual lockouts](../how-to/configure-lockout-and-rate-limits.md).
