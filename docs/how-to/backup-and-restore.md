# Backing Up and Restoring PostgreSQL State

This guide shows how to take consistent logical backups of a `persica` PostgreSQL database and restore them into a clean target database. Follow these steps before server upgrades, schema migrations, or host changes on deployments that use PostgreSQL persistence.

## Prerequisites for Logical Backups

Before you back up or restore a database, verify that the following prerequisites exist:

- PostgreSQL client utilities (`pg_dump`, `createdb`, `dropdb`, and `psql`) are available on `PATH`.
- You have the PostgreSQL connection URI from `PERSICA_DATABASE_URL` or your mode-`0600` `store.url_file`.
- You have the `persica` TOML configuration file whose `server.issuer` matches the backed-up deployment.

## Creating a Logical Backup

Create a consistent logical SQL backup without embedding role ownership or environment-specific privileges:

```sh
pg_dump --no-owner --no-privileges --file persica-backup.sql "$PERSICA_DATABASE_URL"
chmod 600 persica-backup.sql
```

This backup captures `_sqlx_migrations` and all runtime tables from one consistent database snapshot. Because the dump contains hashed session identifiers, parked authorization state, and hashed authorization codes, restrict local file permissions to mode `0600`. Store off-host copies in encrypted backup storage.

## Restoring into a Clean Database

Always restore into a fresh empty database so that the existing production database remains intact until verification succeeds.

1. Create an empty target database and load the SQL dump with `ON_ERROR_STOP=1` so that `psql` aborts immediately on any error:

```sh
createdb persica_restored
psql -v ON_ERROR_STOP=1 -d persica_restored -f persica-backup.sql
```

2. Verify that the `instance` table inside the restored database matches `server.issuer` in your configuration file:

```sh
psql -d persica_restored -c "SELECT id, issuer, schema_version FROM instance;"
```

Confirm that this query returns one row with `id = 1` and the exact `issuer` string configured in `[server]`. If `server.issuer` differs from `instance.issuer`, then `persica` refuses startup to protect the one-store-per-trust-domain invariant.

3. Point `PERSICA_DATABASE_URL` or your mode-`0600` `store.url_file` to the restored database and start `persica`:

```sh
export PERSICA_DATABASE_URL="postgres://persica:password@127.0.0.1:5432/persica_restored"
cargo run -p persica-server --locked -- serve --config config/postgres.example.toml
```

## Verifying Readiness and Grant Continuity

Confirm that the restored deployment starts cleanly and passes live database probes.

1. Verify that the JSON `"listening"` startup record reports `"store":"postgres"` with the expected `issuer` and `key` values.
2. Probe `/readyz` over TLS 1.3 with HTTP/2:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/readyz
```

3. Verify that the server returns HTTP `200` with `{"status":"ready","checks":{"signing":"ok","store":"ok"}}`.

Active sessions, parked requests, lockout windows, and unredeemed authorization codes present during `pg_dump` continue working until their expiration timestamps elapse. Consumed authorization codes remain recorded in `grant_code`, which preserves single-use replay detection. To exercise this backup-and-restore path locally, run `cargo xtask verify-postgres` as documented in [Verifying Builds, Running Gates, and Rolling Back](verify-and-rollback.md).

## Reversing a Failed Restore

Because the restore targets a separate clean database (`persica_restored`), rolling back a failed restore leaves the original database untouched.

1. Stop the `persica` process pointing to the failed target database with `SIGINT` or `SIGTERM`.
2. Remove the incomplete restored database if you do not need it for post-mortem inspection:

```sh
dropdb persica_restored
```

3. Restore `PERSICA_DATABASE_URL` or your mode-`0600` `store.url_file` to the original database URI.
4. Start `persica` against the original database and verify that `/readyz` returns HTTP `200` with `{"status":"ready","checks":{"signing":"ok","store":"ok"}}`.
