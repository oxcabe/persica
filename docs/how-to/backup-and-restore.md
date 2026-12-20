# Backing Up and Restoring PostgreSQL State

This guide shows how to take consistent logical backups of a `persica` PostgreSQL database and restore them into a clean target database. Follow these steps before server upgrades, schema migrations, or host changes on deployments that use PostgreSQL persistence.

## Prerequisites for Logical Backups

Before you back up or restore a database, verify that the following prerequisites exist:

- PostgreSQL client utilities (`pg_dump`, `createdb`, `dropdb`, and `psql`) are available on `PATH`.
- You have the PostgreSQL connection URI from `PERSICA_DATABASE_URL` or your mode-`0600` `store.url_file`.
- You have a compatible binary, the configuration with the original `server.issuer`, and the matching external signing keys, TLS material, and any ACME storage key. The database backup does not include these files.
- For a planned cutover, stop writes from all replicas before the final backup. Keep traffic off the restored deployment until you verify it.

## Creating a Logical Backup

Create the dump in a private directory on encrypted storage. Use a fresh path for each backup. The dump contains credentials, authentication factors, grants, and audit records. The following example uses a local PostgreSQL connection configured for the database role. Use the same connection settings as your deployment.

```sh
umask 077
pg_dump --no-owner --no-privileges --file persica-backup.sql persica
```

Record the binary version and backup time with the dump. Protect off-host copies and periodically test a restore. A snapshot omits later changes, including consumed codes, revocations, password changes, and factor resets. Before a disaster recovery cutover, reconcile those changes or invalidate affected state according to your incident recovery policy.

## Restoring into a Clean Database

Always restore into a fresh empty database so that the existing production database remains intact until verification succeeds.

1. Create an empty target database and load the SQL dump with `ON_ERROR_STOP=1` so that `psql` aborts immediately on any error:

```sh
createdb persica_restored
psql -X --single-transaction -v ON_ERROR_STOP=1 -d persica_restored -f persica-backup.sql
```

2. Verify that the `instance` table inside the restored database matches `server.issuer` in your configuration file:

```sh
psql -X -d persica_restored -c "SELECT id, issuer, schema_version FROM instance;"
```

Verify that the query returns one row with `id = 1`, the configured issuer, and the schema version for your binary. This release expects version `13`. Startup checks the complete migration history, including each checksum. If verification fails, check the backup and binary version. Do not edit `instance` or `_sqlx_migrations`.

3. Point `PERSICA_DATABASE_URL` or your mode-`0600` `store.url_file` to the restored database and start `persica`:

```sh
export PERSICA_DATABASE_URL="postgres:///persica_restored?host=/var/run/postgresql"
cargo run -p persica-server --locked -- serve --config config/postgres.example.toml
```

Restart every replica against the restored database. A restored revision can refer to an older publication. Keep the matching active and staged private files with the backup under separate access controls. Verify the restored key identifiers and retirement deadlines before resuming issuance.

## Verifying Readiness and Grant Continuity

Confirm that the restored deployment starts cleanly and passes live database probes.

1. Verify that the JSON `"listening"` startup record reports `"store":"postgres"` with the expected `issuer` and `key` values.
2. Probe `/readyz` over TLS 1.3 with HTTP/2:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/readyz
```

3. Verify that the server returns HTTP `200` with `{"status":"ready","checks":{"signing":"ok","store":"ok"}}`.

Only state committed before the snapshot can survive recovery. Check that the restored server recognizes a representative client and verify factor enrollment and grant continuity in an isolated environment. The `cargo xtask verify-postgres` suite exercises the [restore procedure](verify-and-rollback.md) on a disposable database.

## Reversing a Failed Restore

Because the restore targets a separate clean database (`persica_restored`), rolling back a failed restore leaves the original database untouched.

1. Stop the `persica` process pointing to the failed target database with `SIGINT` or `SIGTERM`.
2. Remove the incomplete restored database if you do not need it for post-mortem inspection:

```sh
dropdb persica_restored
```

3. Restore `PERSICA_DATABASE_URL` or your mode-`0600` `store.url_file` to the original database URI.
4. Start `persica` against the original database and verify that `/readyz` returns HTTP `200` with `{"status":"ready","checks":{"signing":"ok","store":"ok"}}`.
