# Deploying with PostgreSQL Persistence

This guide shows how to configure `persica` to persist runtime state in PostgreSQL 18 instead of in-memory storage. Use this procedure when sessions, grants, lockout windows, MFA factors, client registrations, and audit logs must survive restarts or serve multiple stateless replicas.

## Prerequisites and Transport Boundary

Before you configure PostgreSQL persistence, verify that the following prerequisites exist:

- A running PostgreSQL 18 instance with client utilities (`createdb` and `psql`) available on `PATH`.
- One dedicated empty database for this deployment `server.issuer`, because `persica` enforces one store per trust domain.
- A valid `persica` configuration file based on [config/postgres.example.toml](../../config/postgres.example.toml).

The server does not negotiate TLS inside its PostgreSQL driver (`sqlx` with `tls-none`) so the default build stays free of C and assembly. Both `persica serve` and `persica migrate` refuse non-loopback cleartext TCP connection URIs at startup unless `store.allow_insecure_tcp = true` is explicitly configured. Unix domain sockets and loopback TCP hosts (`127.0.0.0/8`, `::1`, and `localhost`) are always permitted. For remote managed PostgreSQL deployments, route database traffic through a pod-local mTLS sidecar (`pg-tls-sidecar`, as documented in [Deploying on Kubernetes at Cloud Scale](deploy-on-kubernetes.md)) or set `store.allow_insecure_tcp = true` only inside an encrypted service mesh.

## Configuring the Store Table

Adding a `[store]` table to your TOML configuration moves all runtime state, client and principal registrations, MFA factors, signing-key metadata, and audit records from memory to PostgreSQL. Review [config/postgres.example.toml](../../config/postgres.example.toml) for a working development example.

Supply the PostgreSQL connection URI through one of two mutually exclusive fields in `[store]`:

- **`store.url_env`:** Specify an ASCII environment variable name (up to 128 bytes of letters, digits, and underscores, starting with a letter or underscore) that holds the PostgreSQL connection URI.
- **`store.url_file`:** Specify a path to a file that holds the PostgreSQL connection URI with owner-only permissions (`0600` or `0400`).

Startup refuses inline connection strings in TOML files so that database credentials never enter configuration files. Shared permissions such as `0644` on `store.url_file` are refused with no waiver; run `chmod 600 <path>` to fix a shared mode. At runtime, `persica` zeroizes the loaded URI buffer after building connect options and disables SQL statement logging on every pooled connection.

You can tune optional `[store]` pool, timeout, and transport-guard fields (`max_connections`, `acquire_timeout_seconds`, `idle_timeout_seconds`, `statement_timeout_seconds`, and `allow_insecure_tcp`). Consult [Configuration Reference](../reference/configuration.md) for default values, permitted ranges, and startup refusals.

## Migrating an Empty Database

The `persica serve` command never executes schema DDL. Create an empty database and apply embedded migrations explicitly before starting the server.

1. Create an empty database and export the connection URI (or write that URI to your mode-`0600` `store.url_file`):

```sh
createdb persica
export PERSICA_DATABASE_URL="postgres://persica:password@127.0.0.1:5432/persica"
```

2. Run the embedded migrations from the repository root:

```sh
cargo run -p persica-server --locked -- migrate --config config/postgres.example.toml
```

This command applies all embedded schema migrations, binds the single-row `instance` table to `server.issuer`, prints one structured JSON `"migrated"` record reporting the current `schema_version`, and exits with status `0`.

The embedded schema stores runtime authorization state, refresh-token families, signing-key metadata, dynamic client and principal registrations, MFA factors, Pushed Authorization Requests, single-use replay entries, encrypted ACME accounts, certificates, and validation challenges, and append-only audit events. For feature configuration and recovery, see [Configuring WebAuthn Passkeys and TOTP Multi-Factor Authentication](configure-passkeys-and-totp.md), [Configuring Service Accounts, Pushed Authorization Requests, and DPoP](configure-services-par-and-dpop.md), and [Managing Signing Keys, Automatic HTTPS, and Credentials](manage-keys-and-tls.md).

The migrator checks that recorded migrations form a successful prefix of the embedded history with matching checksums and a matching issuer and version. It commits pending migrations and the issuer binding together. A failed migration rolls back the transaction.

Running `persica migrate` again against an already migrated database for the same issuer is idempotent and logs `"newly_applied":0`. If the database is bound to a different `server.issuer`, then both `migrate` and `serve` exit with status `1` without modifying the schema. Starting `serve` against an unmigrated database also exits with status `1` and directs you to run `persica migrate`.

## Starting the Server and Verifying Readiness

Use the same issuer, policy, and private signing files on each replica. The server role needs `SELECT` on `instance`, `UPDATE` on its `key_revision`, `client_revision`, and `max_signing_lifetime_ms` columns, and `SELECT`, `INSERT`, and `UPDATE` on `signing_key`. Keep schema ownership with the migration role. Stop older binaries before changing schema versions.

After migration succeeds, start `persica` with the same configuration file and connection source:

```sh
cargo run -p persica-server --locked -- serve --config config/postgres.example.toml
```

1. Confirm that the JSON `"listening"` record reports `"store":"postgres"`.
2. Probe `/readyz` on each replica to check signing readiness and database access.

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/readyz
```

A ready replica can read the current publication from the writable primary and has matching files for the active and staged keys. The probe returns HTTP `200` in this case.

```json
{"status":"ready","checks":{"signing":"ok","store":"ok"}}
```

If PostgreSQL enters recovery, reports a read-only transaction, becomes unreachable, or exceeds the timeout, `/readyz` returns HTTP `503` with `{"status":"unready","checks":{"signing":"ok","store":"unavailable"}}`. The `/healthz` route remains `200` so that orchestrators stop routing traffic without restarting a healthy process during a database outage.

If `checks.signing` reports `unavailable`, restore the matching local key files and repeat the probe. See [Rotating Signing Keys](rotate-signing-keys.md) for staging and promotion across replicas.

## Ephemeral Row Pruning Behavior

While running in PostgreSQL mode, `persica` runs one background pruning task every 60 seconds. Each pass deletes expired rows from `parked_request`, `par_request`, `session`, `attempt_window`, `auth_challenge`, `replay_jti`, `acme_challenge`, and expired access-token records in `grant_token`.

Pruning removes noninteractive grants with no remaining tokens. It preserves authorization code grants and `grant_code` records for replay detection across restarts. On `SIGINT` or `SIGTERM`, the server stops accepting connections, drains in-flight requests within 5 seconds, stops the pruning task, and closes the database pool cleanly.

## Reversing a PostgreSQL Store Change

To revert from PostgreSQL to in-memory storage, restore your previous configuration file that omits `[store]` and restart `persica`. Confirm that the startup log reports `"store":"memory"` and that `/readyz` returns `{"status":"ready","checks":{"signing":"ok"}}`.

Switching back to in-memory storage rebuilds the configured registrations. Existing sessions, parked requests, and unredeemed codes stored in PostgreSQL do not carry over. To stay on PostgreSQL and recover prior database state, follow [Backing Up and Restoring PostgreSQL State](backup-and-restore.md).
