# Operational Failure Analysis: Store Loss, Key Loss, and Clock Skew

This reference specifies runtime behavior, detection signals, and recovery steps for three critical infrastructure failure modes: **store loss**, **key loss**, and **clock skew**. Executable fault-injection tests in [crates/persica-server/tests/failure_modes.rs](../../crates/persica-server/tests/failure_modes.rs) and live PostgreSQL checks in `cargo xtask verify-postgres` exercise the failure modes described here.

## Failure Mode 1: Store Loss

Store loss covers PostgreSQL unavailability, connection pool exhaustion (`acquire_timeout_seconds`), statement timeouts (`statement_timeout_seconds`), read-only failover states, and network partition between `persica` and the database.

### Behavior by Endpoint

The table describes a complete outage. During a read-only transition, reads can still succeed. The readiness check reports the transaction mode of a pooled connection. If you change the default mode for new connections, recycle existing connections before verifying the change.

| Surface | Behavior during store loss | Security and availability rationale |
| --- | --- | --- |
| `GET /healthz` | Returns HTTP `200` (`{"status":"ok"}`) | Process liveness stays decoupled from downstream database health so orchestrators do not crash-loop healthy instances. |
| `GET /readyz` | Returns HTTP `503` (`{"status":"unready","checks":{"signing":"ok","store":"unavailable"}}`) after the next failed probe | The probe checks transaction mode and recovery state. It has a 2-second timeout and shares cached results for 500 ms. |
| `GET /.well-known/*` and `GET /oauth2/jwks` | Returns HTTP `200` from atomic in-memory `PublishedMetadata` | Resource servers and relying parties continue verifying already-issued JWTs offline without interruption. |
| `POST /oauth2/par`, `GET` and `POST /oauth2/authorize`, `POST /oauth2/token`, `POST /oauth2/revoke`, `POST /oauth2/introspect`, `GET` and `POST /oauth2/userinfo`, `GET` and `POST /oauth2/session/end`, `/oauth2/totp/*`, and `/oauth2/webauthn/*` | Returns HTTP `503` with an empty body | Every storage failure returns `Fault::Unavailable` in `carozo`. No `Fault` ever degrades to `200`, `400`, or `{"active":false}`, preventing fail-open acceptance or silent bypass of revocation and lockout checks. |
| Isolated `[admin]` entity, lockout, and audit routes | Returns HTTP `503` with an empty body | Mutating and audit query routes fail closed until PostgreSQL recovers. |
| `AuditSink::record` write failure after a protocol decision | Protocol response proceeds unchanged; structured JSON stdout audit still emits | `diagnostics::persist_audit` logs an operational error and increments `persica_audit_sink_errors_total` so transient audit-table contention never blocks already-decided denials or grants. |

### Detection Signals

Monitor the following readiness, metric, and log signals to detect store loss immediately:

- `/readyz` returns HTTP `503` and Prometheus gauge `persica_ready` reports `0`.
- `persica_http_requests_total{status_class="5xx"}` increases across stateful routes.
- `persica_audit_sink_errors_total` increases when `audit_event` writes fail while other ports succeed.
- Structured JSON logs emit `"ephemeral store pruning pass failed"` on the 60-second background pruner tick and `"failed to persist security audit trail"` on sink write errors.

### Recovery and Rollback

Follow these steps to recover after PostgreSQL returns:

1. Restore PostgreSQL connectivity or promote a writable primary database. `sqlx` connection pools reconnect automatically without restarting `persica`.
2. Confirm that `/readyz` returns HTTP `200` (`"store":"ok"`) and `persica_ready` returns `1`.
3. If the database was rebuilt from backup, follow [Back Up and Restore a Store](../how-to/backup-and-restore.md) and confirm that `persica migrate --config <path>` reports the current embedded schema version matching `server.issuer` before admitting traffic.

## Failure Mode 2: Key Loss

Key loss covers missing or corrupted signing key files, accidental deletion of a verify-only key during rollover, signing key compromise, and loss or expiration of the TLS 1.3 transport private key.

### Blast Radius by Scenario

| Scenario | Behavior at startup | Behavior during live operation |
| --- | --- | --- |
| Active or verify-only signing key file deleted, corrupted, or mode `!= 0600` | Startup refuses and exits with status `1`, naming the file path and reason without printing key bytes. | Live `SIGHUP` or `POST /admin/v1/keys/stage` fails closed (`400 invalid_key_file` or warning log) and preserves the previously loaded `Arc<KeyRingSnapshot>` with zero dropped token signings. |
| Premature removal of a rotated signing key | `PostgresStore::sync_signing_keys` refuses startup if a retired `kid` is reactivated or if a `kid` public key changes. | `POST /admin/v1/keys/retire` and `SIGHUP` refuse retirement (`409 retention_not_elapsed`) until `retire_at = deactivated_at + longest_token_lifetime` elapses, preventing premature verification outages for in-flight tokens. |
| Signing private key compromised | Not detectable by file checks alone. | Operator must stage and promote a fresh `kid` immediately (see [Rotate Signing Keys](../how-to/rotate-signing-keys.md)). Because retired keys cannot be reactivated, the compromised `kid` remains permanently blocked after retirement; revoke active grants via `/oauth2/revoke` or wait for `access_token_lifetime_seconds` to expire offline tokens. |
| TLS transport key or certificate missing, mismatched, mode `!= 0600`, or expired | Startup refuses and exits with status `1`. | Live `SIGHUP` or `POST /admin/v1/tls/reload` fails closed (`400 invalid_tls_certificate` or warning log) and keeps the previously active `CertifiedKey` serving both public and `[admin]` listeners. |
| Active TLS certificate expires while running | Startup refuses an expired certificate immediately. | Existing HTTP/2 connections continue until `MAX_CONNECTION_LIFETIME` (1,800 seconds), while new clients reject the expired leaf certificate during TLS 1.3 handshake until an operator replaces the files and triggers `SIGHUP` or `POST /admin/v1/tls/reload`. |

### Detection Signals

Monitor the following gauges and structured log warnings to detect key and certificate problems:

- `persica_signing_keys_published` gauge tracks the live JWKS key count; `GET /admin/v1/keys` exposes exact `status` and `retire_at_ms` deadlines.
- `persica_tls_certificate_not_after_timestamp_seconds` enables alerting weeks before TLS expiration (for example, alert when `persica_tls_certificate_not_after_timestamp_seconds - time() < 14 * 86400`).
- `SIGHUP` failures emit structured `WARN` JSON logs naming the refused reload (`"signing key reload refused on SIGHUP"` or `"transport certificate reload refused on SIGHUP"`).

### Recovery and Rollback

Follow these steps to recover from key or certificate failures:

1. **Corrupted or missing key during live rotation:** Restore the intact mode-`0600` PEM file and re-run `SIGHUP`, `POST /admin/v1/keys/stage`, or `POST /admin/v1/tls/reload`. Because live reloads fail closed, the process continues serving unaffected while the operator fixes the files.
2. **Compromised signing key:** Generate a new `P-256`, `P-384`, `Ed25519`, or `ML-DSA` PKCS#8 key (`chmod 600`), then stage and promote it immediately via `/admin/v1/keys/{stage,promote}`. Force re-authentication or revoke affected grants, and retire the compromised `kid` as soon as the emergency window permits.
3. **Lost TLS private key:** Mint a replacement TLS certificate and mode-`0600` key pair, place both at `tls.certificate` and `tls.key`, and trigger `SIGHUP` or `POST /admin/v1/tls/reload`.

## Failure Mode 3: Clock Skew

Every request handler reads the system clock once (`Timestamp` in Unix milliseconds) and passes that single value into `carozo`. PostgreSQL never evaluates token expiry or session deadlines using `NOW()`; `persica` supplies every deadline explicitly so database-host clock skew cannot diverge from issuer time.

### Blast Radius Across Time-Sensitive Primitives

| Primitive | Forward skew on `persica` (`now` jumps ahead) | Backward skew on `persica` (`now` jumps behind) |
| --- | --- | --- |
| Issued JWTs (`at+jwt` and ID tokens) | Tokens minted with future `iat` and `exp`. Per RFC 7519 erratum 7720, `carozo` does not reject tokens solely for future `iat`, relying on `exp` for expiration; third-party relying parties enforcing strict `iat` leeway (typically 60 seconds) reject tokens until clocks converge. | Tokens appear to expire early at relying parties and resource servers (`exp <= rp_now`), causing `401 invalid_token` rejections until clocks synchronize. |
| Authorization codes (`60 s`) and parked requests (`300 s`) | Codes and parked requests created before a forward jump expire prematurely (`400 invalid_grant` or sign-in restart). | Codes and parked requests remain redeemable longer by the magnitude of the backward jump. |
| Interactive sessions (`Sessions::touch`) | Sessions expire earlier than intended, prompting fresh sign-in. | `Sessions::touch` computes `max(stored_expires_at, next_expires_at)` monotonically, so backward clock skew never shortens an active session. |
| Sign-in lockout (`AttemptLimiter`) | Active lockout windows (`locked_until`) release earlier by the forward offset. | Active lockout windows persist longer until `now >= locked_until`; operators can clear affected names immediately via `DELETE /admin/v1/lockouts/{principal_name}`. |
| Signing key retention (`retire_at`) | Forward jumps larger than `longest_token_lifetime` can cause premature retirement before relying parties observe token expiration. | Backward jumps block retirement past real wall time until clocks converge, which fails safe by keeping verification keys published longer. |
| TLS 1.3 leaf certificate validity | Forward skew past `notAfter` causes `Tls::load` and `Tls::reload` to refuse the certificate fail-closed. | Backward skew before `notBefore` causes `Tls::load` and `Tls::reload` to refuse a freshly issued certificate fail-closed until `now >= notBefore`. |
| RP-initiated logout (`id_token_hint`) | Unaffected because `VerifiedIdTokenHint` validates signature and issuer without rejecting expired ID tokens per OIDC RP-Initiated Logout 1.0. | Unaffected for the same reason. |

### Detection Signals and Operational Bounds

Enforce the following host clock bounds and alerts across all nodes:

- Synchronize every `persica` host with monotonic slewing NTP (`chrony` or `systemd-timesyncd`) and alert if host offset exceeds `500 ms`. Never step system clocks backward across active authorization windows.
- Monitor spikes in `persica_audit_events_total{event="code_expired"}`, `persica_audit_events_total{event="refresh_token_expired"}`, and `persica_audit_events_total{event="userinfo_denied"}`, which signal time divergence between `persica` and relying parties.
- Monitor failed `SIGHUP` or `POST /admin/v1/tls/reload` events reporting `"the leaf certificate is not valid yet"` or `"the leaf certificate has expired"`.

### Clock Skew Recovery

Follow these steps to recover from host clock divergence:

1. Restore NTP synchronization on the affected host and verify that the offset is under `500 ms`.
2. If backward skew trapped principals in extended lockouts, clear specific windows through `DELETE /admin/v1/lockouts/{principal_name}`.
3. If forward skew caused clients to reject tokens with future `iat` claims, re-issue tokens once clocks converge; no database migration or signing key rotation is required.
