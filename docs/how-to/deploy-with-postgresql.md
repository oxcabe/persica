# Run Two Replicas With PostgreSQL

Run two Persica processes for the same issuer. When you change a client through the first process, the second must see the change. Both replicas use one writable PostgreSQL primary.

## Before You Start

For a local trial, [prepare a PostgreSQL 18 database](../tutorials/local-postgresql.md). Keep that terminal for administration. You will run each replica in its own terminal so you can see its logs and stop it with `Ctrl+C`. Stop any previous server on ports `8080`, `8081`, `8443`, or `8444`.

If you have your own database, use a dedicated database and separate logins for migrations and application traffic. The examples use these names.

- `persica_migrator` owns the `persica` database.
- `persica_app` serves requests and has no inherited privileges.
- `~/persica-lab` is a private working directory containing the `persica` binary, [grant-runtime.sql](../../deploy/postgres/grant-runtime.sql), and the PostgreSQL socket. In these commands, `$PWD` points to that directory.

Substitute your connection settings throughout. For a remote database, use a [local TLS proxy](deploy-on-kubernetes.md#configure-connections-and-trust). The database driver has no TLS support. Setting `store.allow_insecure_tcp` adds no encryption.

## Create the Issuer Once

In the administration terminal, initialize a new issuer. Keep the one-time token in a private file for the checks below. Use a fresh directory with no existing `admin.token`.

```sh
cd ~/persica-lab
umask 077
set -o noclobber
./persica init --dir issuer --issuer https://localhost:8080 --store postgres |
  jq -er .admin.token > admin.token
```

Check that `admin.token` is nonempty. The `noclobber` option prevents the shell from overwriting an existing token. Both replicas use the issuer, policy, and key material that you just created.

### Prepare a Test Client

For the local trial, add this registration at the end of `issuer/persica.toml`. You will add a second scope through the administrative API later.

```toml
[[clients]]
identifier = "catalog"
client_type = "web"
redirect_uris = ["https://catalog.example.test/callback"]
scopes = ["openid"]
audience = ["https://api.example.test"]
```

If you plan to [practice key rotation](rotate-signing-keys.md), change these three values in the existing `[policy]` table **before the first startup of this test issuer**. You can then observe retirement after a minute. Shortening lifetimes later cannot shorten an existing retention window.

```toml
access_token_lifetime_seconds = 60
id_token_lifetime_seconds = 60
refresh_token_lifetime_seconds = 60
```

## Migrate the Empty Database

Run the migration as the database owner. The server requires an existing schema.

```sh
PERSICA_DATABASE_URL="postgres:///persica?host=$PWD&user=persica_migrator" \
  ./persica migrate --config issuer/persica.toml
```

Look for `migrated`, issuer `https://localhost:8080`, and `schema_version` `13`. Repeating the migration reports `"newly_applied":0`. If the issuer or migration history differs, stop and check the database and configuration. Leave the migration records intact.

## Grant Runtime Access

Run [grant-runtime.sql](../../deploy/postgres/grant-runtime.sql) as the owner after migration and after restoring a dump without privileges. The script grants access across the entire `public` schema. Use it only in a dedicated database. In the same transaction, it limits which issuer fields the application can change and protects the migration history, signing key records, and audit log.

```sh
psql -X -h "$PWD" -U persica_migrator -d persica \
  -v ON_ERROR_STOP=1 -v runtime_role=persica_app -f grant-runtime.sql
```

Expect `COMMIT`. Use the application login for both replicas from now on.

## Start the First Replica

In a second terminal, start the first process and leave it running.

```sh
cd ~/persica-lab
PERSICA_DATABASE_URL="postgres:///persica?host=$PWD&user=persica_app" \
  ./persica serve --config issuer/persica.toml
```

Wait for the `listening` log entry. Check that the store is `postgres`. If startup fails, [diagnose the failure](../reference/failure-analysis.md) before continuing.

In the administration terminal, copy the public CA certificate that Persica created on startup. Check readiness.

```sh
cp issuer/tls/ca-cert.pem .
./persica probe --url https://localhost:8080/readyz --ca-bundle ca-cert.pem
```

The probe must exit successfully. Use `admin.token` and `ca-cert.pem` to [set up curl for the administrative listener](operate-admin-api-and-metrics.md#connect-to-the-administrative-listener). Save `admin.curl` in `~/persica-lab`.

## Add a Second Replica

In the administration terminal, copy the configuration.

```sh
cp issuer/persica.toml issuer/second.toml
```

In `issuer/second.toml`, change only the two `listen` values.

| Table | First replica | Second replica |
| --- | --- | --- |
| `[server]` | `127.0.0.1:8080` | `127.0.0.1:8081` |
| `[admin]` | `127.0.0.1:8443` | `127.0.0.1:8444` |

Keep `server.issuer` at `https://localhost:8080` in both files. The two processes on this host share the same private files. On separate hosts, provision the [required files](../reference/state-and-reloads.md#files-to-preserve) on every replica.

In a third terminal, start the second process.

```sh
cd ~/persica-lab
PERSICA_DATABASE_URL="postgres:///persica?host=$PWD&user=persica_app" \
  ./persica serve --config issuer/second.toml
```

Wait for `listening`. In the administration terminal, check the new process directly.

```sh
./persica probe --url https://localhost:8081/readyz --ca-bundle ca-cert.pem
curl -q --cacert ca-cert.pem https://localhost:8081/.well-known/openid-configuration
```

The second replica must be ready and advertise the original issuer, `https://localhost:8080`. [Check both public key sets](rotate-signing-keys.md#check-each-replica) before routing traffic.

## Verify a Shared Registration

On the test issuer, read the initial registration through the second replica.

```sh
curl -q --config admin.curl https://localhost:8444/admin/v1/clients/catalog
```

Expect only `openid` in `scopes`. Add `profile` through the first replica. A `PUT` replaces the registration, so include all the fields you want to keep.

```sh
curl -q --config admin.curl --request PUT \
  --json '{
    "client_type": "web",
    "redirect_uris": ["https://catalog.example.test/callback"],
    "scopes": ["openid", "profile"],
    "audience": ["https://api.example.test"]
  }' https://localhost:8443/admin/v1/clients/catalog
```

Repeat the read on port `8444`. Both responses must now include `openid` and `profile`. The files still list only `openid`. PostgreSQL keeps the updated registration when either process restarts.

You can now [rotate the signing key](rotate-signing-keys.md) or [restore a backup](backup-and-restore.md).

## Stop the Local Deployment

Press `Ctrl+C` in each server terminal. Wait for both processes to exit before you [stop the local database](../tutorials/local-postgresql.md#stop-the-database).
