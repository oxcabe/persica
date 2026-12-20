# Restore an Issuer Into a Separate Database

Rehearse a planned PostgreSQL 18 cutover without overwriting the original database. You will compare the issuer, signing state, and a client registration before and after the restore. Then you will undo the client change on the restored copy.

For the exercise, use the same shell and two running processes from [Run Two Replicas With PostgreSQL](deploy-with-postgresql.md#verify-a-shared-registration). You can also start here after [rotating the signing key](rotate-signing-keys.md). The commands reuse that private directory, the original configuration, and the same binary.

## Record What Must Survive

Pause administrative changes, reconciliation, and key rotation. In a deployment, drain incoming traffic and stop background writers before the final backup. Save the binary version, backup time, issuer, and expected schema version. Protect the [matching external files](../reference/state-and-reloads.md#files-to-preserve) separately.

In this exercise, record the current public keys, retirement deadlines, and test client while both processes are available.

```sh
persica_admin 8443 keys | jq -eS . > "$lab/keys-before.json"
persica_admin 8443 clients/catalog | jq -eS . > "$lab/client-before.json"
persica_public 8080 oauth2/jwks | jq -eS . > "$lab/jwks-before.json"
```

Check that the commands succeeded. Stop both processes and wait for them to exit.

```sh
kill -TERM "$first_pid" "$second_pid"
wait "$first_pid"
wait "$second_pid"
```

## Take a Logical Backup

Use the migration owner and a fresh destination. Store real backups on encrypted storage with restricted access. The dump can contain password verifiers, factors, grants, and audit records.

```sh
pg_dump -h "$socket" -U persica_migrator --no-owner --no-privileges \
  --file "$lab/backup.sql" persica
```

[`pg_dump`](https://www.postgresql.org/docs/18/app-pgdump.html) takes a consistent snapshot. The options omit object ownership commands and privileges. Preserve the role definitions separately when moving between clusters.

## Restore as the Owner

Use a new database. Restore only a dump you trust. [`psql` executes the SQL in it](https://www.postgresql.org/docs/18/backup-dump.html) as the connected role. The transaction and error settings prevent a partial import.

```sh
createdb -h "$socket" -O persica_migrator -T template0 persica_restored
psql -h "$socket" -U persica_migrator -X -v ON_ERROR_STOP=1 \
  --single-transaction -d persica_restored -f "$lab/backup.sql"
psql -h "$socket" -U persica_migrator -X -d persica_restored \
  -c 'SELECT id, issuer, schema_version FROM instance'
```

Expect one row with ID `1`, issuer `https://localhost:8080`, and schema version `13`. The binary also checks migration history and checksums. On a mismatch, check the backup and binary. Do not edit `instance` or `_sqlx_migrations`.

[Reapply runtime privileges](deploy-with-postgresql.md#grant-runtime-access) to the restored database before starting Persica.

```sh
psql -h "$socket" -U persica_migrator -X -v ON_ERROR_STOP=1 \
  -v runtime_role=persica_app -d persica_restored -f deploy/postgres/grant-runtime.sql
```

## Check the Restored State

Start one isolated process with the original issuer and the new database name. Use the runtime login.

```sh
export PERSICA_DATABASE_URL="postgres:///persica_restored?host=$socket&user=persica_app"
"$persica" serve --config "$config" > "$lab/restored.log" 2>&1 &
first_pid=$!
```

Wait for `listening` and `"store":"postgres"` in `"$lab/restored.log"`. Check the original TLS name and CA. Compare the restored records to the saved responses.

```sh
persica_public 8080 readyz | jq .
persica_public 8080 .well-known/openid-configuration | jq .issuer
persica_public 8080 oauth2/jwks | jq -S . | diff -u "$lab/jwks-before.json" -
persica_admin 8443 keys | jq -S . | diff -u "$lab/keys-before.json" -
persica_admin 8443 clients/catalog | jq -S . | diff -u "$lab/client-before.json" -
persica_admin 8443 clients/catalog | jq .scopes
```

Expect `ready`, the original issuer, **no differences** from the three comparisons, and both `openid` and `profile`. The initial file names only `openid`. Restarting with that file preserved the newer database entry.

For a real recovery, also check a representative sign-in, factor enrollment, grant, and revocation. Keep traffic off the restored system until you account for any [changes after the snapshot](#decide-whether-to-cut-over). The [PostgreSQL verification suite](../../crates/xtask/src/postgres.rs) checks a restored authorization code, MFA sign-in, service registration, and client permissions with separate database roles.

## Undo the Test Registration Change

Run this step only on the exercise copy. Restore the original client with an explicit replacement, then read the result.

```sh
persica_admin 8443 clients/catalog -X PUT --json '{
  "client_type": "web",
  "redirect_uris": ["https://catalog.example.test/callback"],
  "scopes": ["openid"],
  "audience": ["https://api.example.test"]
}' | jq .scopes
persica_admin 8443 clients/catalog | jq .scopes
```

Both responses should now contain only `openid`. The original database still contains the updated client.

## Decide Whether to Cut Over

A snapshot can restore access that someone revoked later. Account for later password and factor changes, consumed codes, revoked tokens, and signing transitions. Reconcile or invalidate affected state before accepting requests. If you cannot establish which credentials are valid, keep the deployment isolated.

- **Before accepting traffic**, if a check fails, stop the restored process. Preserve the failed target for diagnosis. If the original is still authoritative, reconnect every replica to it and verify readiness and signing on each.
- **After accepting writes**, stop traffic and determine which changes would be lost before switching back. Never let replicas serve the same issuer from two independent writable databases.
- **For a successful cutover**, point every replica at the same restored primary and repeat the checks. Resume traffic, reconciliation, and rotation only after they agree.

For the exercise, stop the restored process and the private cluster.

```sh
kill -TERM "$first_pid"
wait "$first_pid"
pg_ctl -D "$lab/pg" -m fast -w stop
printf '%s\n' "$lab"
```

Check the printed path before deleting the exercise directory. It contains both databases and the dump. Exit the shell.
