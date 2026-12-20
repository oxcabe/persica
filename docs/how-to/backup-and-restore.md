# Restore an Issuer Into a Separate Database

Restore a PostgreSQL 18 backup without overwriting the original database. Before accepting requests, verify that the issuer, public keys, signing state, and client permissions match the backup.

The examples use the [two local replicas](deploy-with-postgresql.md#verify-a-shared-registration) and their administration terminal in `~/persica-lab`. The original database is `persica`. You will create `persica_restored` on the same cluster. For another deployment, substitute the database connections, paths, roles, and trusted listener addresses.

## Record What Must Survive

Drain traffic, pause reconciliation and key rotation, and stop background writers before the final backup. Record the backup time, binary version, issuer, and schema version. Protect the [matching external files](../reference/state-and-reloads.md#files-to-preserve) separately. A database dump alone cannot restore the signing keys.

While you can still reach the administrative listener, choose a client whose permissions you know. For the local example, `catalog` has both `openid` and `profile`, even though its startup configuration lists only `openid`.

In a private directory with fresh filenames, use your [administrative curl configuration](operate-admin-api-and-metrics.md#connect-to-the-administrative-listener) to save the signing state and client. Use the public listener for the JWKS.

```sh
umask 077
curl -q --config admin.curl -o keys-before.json \
  https://localhost:8443/admin/v1/keys
curl -q --config admin.curl -o client-before.json \
  https://localhost:8443/admin/v1/clients/catalog
curl -q -fsS --cacert ca-cert.pem -o jwks-before.json \
  https://localhost:8080/oauth2/jwks
```

Check each response for the expected data. Stop both replicas. For the local processes, press `Ctrl+C` in each server terminal and wait for both to exit. Leave PostgreSQL running.

## Take a Logical Backup

Use the migration owner and a new filename. Protect the dump as sensitive data. It can contain password verifiers, factors, grants, and audit records. Use encrypted storage with restricted access.

```sh
pg_dump -h "$PWD" -U persica_migrator \
  --no-owner --no-privileges -f backup.sql persica
```

Check that [pg_dump](https://www.postgresql.org/docs/18/app-pgdump.html) finished successfully. The dump omits object ownership commands and privileges. Preserve the role definitions separately when moving between clusters.

## Restore as the Owner

Create a new database. If the name already exists, stop and choose another name throughout. Restore only a dump you trust. [psql runs the SQL in it](https://www.postgresql.org/docs/18/backup-dump.html) as the connected role.

```sh
createdb -h "$PWD" -O persica_migrator -T template0 persica_restored
```

Load the dump in one transaction so that a failed statement stops the restore without leaving a partial import.

```sh
psql -X -h "$PWD" -U persica_migrator -d persica_restored \
  -v ON_ERROR_STOP=1 --single-transaction -f backup.sql
```

Confirm the database identity before giving the application access.

```sh
psql -X -h "$PWD" -U persica_migrator -d persica_restored \
  -c 'SELECT id, issuer, schema_version FROM instance'
```

Expect one row with ID `1`, issuer `https://localhost:8080`, and schema version `13` for the local example. The binary also checks migration history and checksums. On a mismatch, check the backup and binary. Do not edit `instance` or `_sqlx_migrations`.

[Reapply runtime privileges](deploy-with-postgresql.md#grant-runtime-access) to the restored database. Look for `COMMIT`.

```sh
psql -X -h "$PWD" -U persica_migrator -d persica_restored \
  -v ON_ERROR_STOP=1 -v runtime_role=persica_app -f grant-runtime.sql
```

## Check the Restored State

In one server terminal, start an isolated replica with the original configuration and the **restored** database. Use the application login.

```sh
cd ~/persica-lab
PERSICA_DATABASE_URL="postgres:///persica_restored?host=$PWD&user=persica_app" \
  ./persica serve --config issuer/persica.toml
```

Wait for `listening` and `"store":"postgres"`. From the administration terminal, confirm readiness and look for the original issuer in discovery.

```sh
./persica probe --url https://localhost:8080/readyz --ca-bundle ca-cert.pem
curl -q --cacert ca-cert.pem \
  https://localhost:8080/.well-known/openid-configuration
```

Compare each response with the copy you saved. Each request must succeed and each `diff` must produce no output.

```sh
curl -q -fsS --cacert ca-cert.pem https://localhost:8080/oauth2/jwks |
  diff -u jwks-before.json -
curl -q --config admin.curl https://localhost:8443/admin/v1/keys |
  diff -u keys-before.json -
curl -q --config admin.curl https://localhost:8443/admin/v1/clients/catalog |
  diff -u client-before.json -
```

Check that both `openid` and `profile` survived the restart. For a real recovery, also verify a representative sign-in, factor enrollment, grant, and revocation. Keep traffic off the new database until you [account for changes after the snapshot](#decide-whether-to-cut-over).

## Undo the Test Registration Change

Run this step only on the local copy. Replace `catalog` with its original registration.

```sh
curl -q --config admin.curl --request PUT \
  --json '{
    "client_type": "web",
    "redirect_uris": ["https://catalog.example.test/callback"],
    "scopes": ["openid"],
    "audience": ["https://api.example.test"]
  }' https://localhost:8443/admin/v1/clients/catalog
```

Read the registration from the restored database.

```sh
curl -q --config admin.curl https://localhost:8443/admin/v1/clients/catalog
```

Both responses must now contain only `openid`. The original database still contains the updated client. Press `Ctrl+C` in the server terminal and [stop the local database](../tutorials/local-postgresql.md#stop-the-database).

## Decide Whether to Cut Over

A snapshot can restore access that someone revoked later. Account for later password and factor changes, consumed codes, revoked tokens, and signing transitions. Reconcile or invalidate affected state before accepting requests. If you cannot establish which credentials are valid, keep the deployment isolated.

- **Before accepting traffic**, if a check fails, stop the restored process. Preserve the failed target for diagnosis. If the original is still authoritative, reconnect every replica to it and verify readiness and signing on each.
- **After accepting writes**, stop traffic and determine which changes would be lost before switching back. Never let replicas serve the same issuer from two independent writable databases.
- **For a successful cutover**, point every replica at the same restored primary and repeat the checks. Resume traffic, reconciliation, and rotation only after they agree.
