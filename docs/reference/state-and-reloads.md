# State, Restarts, and Reloads

One process serves one issuer. Replicas of the same issuer share a writable PostgreSQL primary. Each process also has its own files and memory. Use this page to decide what to update before a [rollback](../how-to/roll-back-a-deployment.md) or [restore](../how-to/backup-and-restore.md).

## What Survives a Restart

With `[store]`, PostgreSQL keeps the following state across restarts.

- **Issuer and schema binding.** Compare the `instance` row with the configured issuer and discovery.
- **Registrations, credentials, and factors.** Read the entry through the administrative listener and check sign-in.
- **Sessions, grants, revocations, replay records, and lockouts.** Test the affected operation. Expiry still applies.
- **Public signing keys and retirement deadlines.** Compare `/admin/v1/keys` with each replica's JWKS.
- **Audit events.** Compare stored records with structured logs and the audit sink error counter.

Each replica needs its own copies of active and staged private signing files. Check its readiness and published keys. A restart resets the HTTP rate counters and token quota usage on that replica.

A client quota such as `tokens_per_minute` limits each process separately, even though its setting belongs to the shared client. Adding replicas can increase aggregate throughput. [Sign-in lockouts](../how-to/configure-lockout-and-rate-limits.md) share their attempt windows through PostgreSQL.

Without `[store]`, each process rebuilds its registrations and signing state from local inputs on startup. Restarting loses runtime changes, sessions, grants, factors, lockouts, and in-memory audit history. Changing storage mode never copies state. An offline verifier can still accept an unexpired signed token after a restart.

## Registrations and Credentials

Startup inserts missing clients, principals, and trusted issuers. It leaves existing database records in place. Editing an initial password verifier and restarting cannot reset an existing principal's password. A deleted registration can return on restart if a startup entry still names it.

- To change a stored entry, use [administrative operations](admin-api.md#registration-operations) or [reconciliation](configuration.md#declarative-reconciliation). Read it back and test its effective permissions.
- To remove an entry, also remove it from startup and desired configuration on every replica. Check the effect on sessions and grants separately.
- To change the administrative bearer token, replace the local verifier and reload each process. The raw token stays with the callers.

A reconciliation run can leave earlier writes in place if a later request fails. An error after a mutation can also leave work outstanding. [Inspect current state before retrying](admin-api.md#partial-writes-and-retries).

## Signing Keys

The first startup initializes the shared signing state from `[keys]`. Later processes join the committed state, including existing deadlines. Each needs local private files for active and staged keys. PostgreSQL holds the public material needed to verify previous signatures. A file-based reload also reads the files named in its desired configuration.

One writer [publishes a change](../how-to/rotate-signing-keys.md). A competing writer with a stale revision must reread the state. Replicas check the current publication when serving discovery, keys, or signed tokens. A replica unable to adopt it can fail readiness even while `/healthz` succeeds.

When the signer changes, the old key remains available for verification. The retention floor uses the greatest token lifetime recorded for the issuer, including refresh tokens. Lowering a lifetime or restarting does not shorten it. Read `retire_at_ms` on the old key. Retired IDs remain reserved.

## What SIGHUP Changes

On Unix, `SIGHUP` asks **one process** to read its configuration again. A parse failure stops the reload. After a successful parse, each component can succeed or fail independently. Check the logs and live state of every affected component.

- **Signing keys** can change the shared publication. Check the desired ring before sending a signal for another purpose.
- **TLS files** reload the certificate and key. Internal TLS issues a new leaf from the existing CA. ACME manages renewal itself.
- **Administrative authentication** reloads the verifier for an existing listener.
- **Mutual TLS** reloads trust bundles for an existing listener. Listener and polling settings require a restart.

Restart to change listener addresses, TLS mode, database connections, token policy, or request limits. Treat the issuer as fixed for the database. A restart cannot change its binding.

The example [Kubernetes deployment](../how-to/deploy-on-kubernetes.md#refresh-pod-credentials) copies credentials into pod-local volumes during initialization. Updating a Secret leaves existing copies untouched. Roll out new pods before using the replacement material.

## Files to Preserve

Keep a compatible binary, configuration, and protected copies of all external inputs for each recovery point.

- Preserve the signing files for the backed-up publication, DPoP nonce secret, and startup verifiers. Keep the administrative token under separate access controls.
- Preserve the transport key and certificate chain for `files` mode or the private CA directory for `internal` mode. Include any mutual TLS trust bundles.
- For ACME, keep the storage directory in file-backed deployments or the matching `tls.storage_key_file` for encrypted records in PostgreSQL.
- Retain the database connection source, roles, and [runtime grant procedure](../how-to/deploy-with-postgresql.md#grant-runtime-access). A logical dump can omit ownership and privileges.

## Expiry and Audit Retention

Every 60 seconds each PostgreSQL-backed process prunes expired parked and pushed requests, sessions, attempt windows, authentication challenges, replay entries, ACME challenges, and access-token records. It also removes noninteractive grants with no tokens. Authorization code grants and code records remain for replay detection.

This task leaves audit history intact. A failed audit write can leave a gap even when the protocol response succeeds. Check `persica_audit_sink_errors_total` and preserve structured output separately.
