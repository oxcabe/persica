# Roll Back a Deployment

First identify what changed. A previous binary, a previous configuration file, and a previous database snapshot recover different parts of a deployment. Check [where the affected state lives](../reference/state-and-reloads.md) before changing any replica.

## Contain the Change

1. Remove affected replicas from traffic. Pause reconciliation, key rotation, migrations, and automated rollouts.
2. Record the issuer, image or binary version, schema version, affected registrations, and active signing IDs. Preserve the current configuration and logs. Keep private keys and credentials out of incident notes.
3. For a database operation, stop writers on every replica. Take a [separate backup](backup-and-restore.md) before changing the database.

To stop a process cleanly, send `SIGTERM` through its service manager or press `Ctrl+C` in its terminal. The server stops accepting connections and gives active requests a five-second drain window. Wait for `stopped` and a successful exit before replacing the process.

## Reverse the Affected Change

Apply only the steps for the affected state. Keep the public issuer and trust relationships consistent across replicas.

### Configuration or Image

Restore the previous settings or binary on an isolated replica first. Use a binary that accepts the current migration history and configuration. If it requires an older schema, [restore a compatible backup into a separate database](backup-and-restore.md#restore-as-the-owner). Account for later writes before cutover. Never edit the migration ledger to force a downgrade.

A Kubernetes rollout undo can restore a pod template. Restore matching ConfigMaps and Secrets separately, then [replace the pods](deploy-on-kubernetes.md#refresh-pod-credentials).

### Registration or Password

In PostgreSQL mode, reapply the previous desired entry through [reconciliation](../reference/configuration.md#declarative-reconciliation) or the [administrative listener](operate-admin-api-and-metrics.md). Read back the stored record and test the affected operation. The [restore exercise](backup-and-restore.md#undo-the-test-registration-change) demonstrates this with a client whose allowed scopes changed.

Remove an obsolete registration from all startup files before deleting its stored entry. Otherwise startup can recreate it. Restoring a registration cannot undo grant revocation or recreate a deleted session.

In memory mode, restoring the startup inputs and restarting rebuilds the registrations. Plan for users to sign in again.

### Signing, Transport, or Administrative Keys

- If the signing change already committed, check every replica against the shared publication. [Recover from the last successful transition](rotate-signing-keys.md#recover-from-a-failed-change). An older file cannot reactivate a demoted ID in PostgreSQL.
- For a failed certificate change in `files` mode, restore a valid, trusted certificate and matching private key. [Reload and check the served fingerprint](manage-keys-and-tls.md#use-a-certificate-from-files) on each replica.
- For an administrative credential change, restore a trusted verifier or issue a replacement. Reload each process, update callers, and test an authenticated read.

If material might be compromised, keep it out of service and follow the [incident guidance](../reference/failure-analysis.md#suspected-key-compromise).

## Verify Before Restoring Traffic

1. Check `/readyz` directly on each replica. Confirm that discovery returns the expected issuer. Compare JWKS responses and the active signing ID.
2. Repeat the affected task. For a client change, check both the intended access and a request that should be refused. For an authentication change, use a test account.
3. Inspect the audit events and recent server errors. Correct the desired configuration before resuming automation so the next run preserves the repair.
4. Return verified replicas to traffic. Monitor readiness and the affected request path as traffic resumes.
