# Run Two Replicas With PostgreSQL

Start two Persica processes for one issuer. Make a change through one process and read it through the other. You can keep both running to [rotate the signing key](rotate-signing-keys.md) or [rehearse a restore](backup-and-restore.md).

Use a dedicated terminal at the repository root. Run `nix develop`, wait for the prompt, and stay in the same shell. You need free loopback ports `8080`, `8081`, `8443`, and `8444`. Stop any previous tutorial first. Stop at the first unexpected result.

## Create a Private Database

Build the binary and start PostgreSQL 18 in a fresh directory. This exercise uses [local trust authentication](https://www.postgresql.org/docs/18/auth-trust.html). Anyone who can reach the socket can connect as any role. Keep the directory private and TCP disabled.

```sh
set -o pipefail
cargo build --locked -p persica-server
persica="$PWD/target/debug/persica"
unset PGDATA PGSERVICE PGHOSTADDR PGHOST PGPORT PGUSER PGDATABASE PGOPTIONS
umask 077
lab=$(mktemp -d /tmp/persica.XXXXXXXX)
socket="$lab/socket"
mkdir -m 700 "$socket"
initdb -D "$lab/pg" --no-locale --encoding=UTF8 --auth-local=trust --auth-host=reject
pg_ctl -D "$lab/pg" -o "-k $socket -h ''" -l "$lab/pg.log" -w start
```

Expect `server started`. Create a database owner for migrations and a separate login for serving requests.

```sh
psql -X -h "$socket" -v ON_ERROR_STOP=1 -d postgres \
  -c 'CREATE ROLE persica_migrator LOGIN' \
  -c 'CREATE ROLE persica_app LOGIN'
createdb -h "$socket" -O persica_migrator persica
```

For a remote database, use a [local TLS proxy](deploy-on-kubernetes.md#configure-connections-and-trust). Persica's database driver has no TLS support. Setting `store.allow_insecure_tcp` disables a connection check and adds no encryption.

## Create the Issuer Once

Generate fresh signing material, an administrative credential, and a configuration file. The command saves the one-time token in the private directory. Use it only with this deployment.

```sh
issuer=https://localhost:8080
config="$lab/issuer/persica.toml"
ca="$lab/issuer/tls/ca-cert.pem"
"$persica" init --dir "$lab/issuer" --listen 127.0.0.1:8080 \
  --issuer "$issuer" --store postgres --tls internal |
  jq -er '.admin.token | select(type == "string" and length > 0)' > "$lab/admin.token"
```

Check that `test -s "$lab/admin.token"` succeeds. The server creates the certificate authority (CA) file on first startup.

For this **disposable issuer only**, set a 60-second lifetime for access, ID, and refresh tokens. This lets you observe signing key retirement in a minute. Shortening a policy later cannot reduce an existing retention window.

```sh
sed -E 's/^(access|id|refresh)_token_lifetime_seconds = .*/\1_token_lifetime_seconds = 60/' \
  "$config" > "$lab/short.toml" &&
  mv "$lab/short.toml" "$config"
```

Add one initial client to the generated file so you can test which registration survives a restart. The callback address is an example. This exercise sends no requests to it.

```sh
cat >> "$config" <<'TOML'

[[clients]]
identifier = "catalog"
client_type = "web"
redirect_uris = ["https://catalog.example.test/callback"]
scopes = ["openid"]
audience = ["https://api.example.test"]
TOML
```

## Migrate the Empty Database

Use the owner login just for this command. `persica serve` requires an existing schema.

```sh
PERSICA_DATABASE_URL="postgres:///persica?host=$socket&user=persica_migrator" \
  "$persica" migrate --config "$config"
```

Check the `migrated` record for `https://localhost:8080` and `schema_version` `13`. Repeating the command for this issuer reports `"newly_applied":0`. If the issuer or migration history differs, stop and check the database and configuration. Leave the migration records intact.

## Grant Runtime Access

Run [grant-runtime.sql](../../deploy/postgres/grant-runtime.sql) as the migration owner after migration and after restoring a dump without privileges. The script assumes that Persica owns the entire `public` schema in a dedicated database and that the runtime login has no inherited privileges. It grants access to tables and sequences, then limits writes to the issuer, migration, signing, and audit records in the same transaction.

```sh
psql -h "$socket" -U persica_migrator -X -v ON_ERROR_STOP=1 \
  -v runtime_role=persica_app -d persica -f deploy/postgres/grant-runtime.sql
```

Expect `COMMIT`. For a managed database, use the owner's connection settings in place of `-h "$socket"` and substitute your database and runtime role. Keep `ON_ERROR_STOP=1`. Run the server as the runtime login.

## Start the First Replica

Use the same writable primary for both processes.

```sh
export PERSICA_DATABASE_URL="postgres:///persica?host=$socket&user=persica_app"
"$persica" serve --config "$config" > "$lab/first.log" 2>&1 &
first_pid=$!
```

Wait for the `listening` entry in `"$lab/first.log"`. Check that the store is `postgres`. If the process exits, [diagnose the startup error](../reference/failure-analysis.md) before continuing.

Define two functions for this shell. The public check connects to a specific port while keeping the issuer hostname for TLS. The administrative check reads the token from disk with [curl 8.3 or later](https://curl.se/docs/manpage.html#--variable).

```sh
persica_public() {
  curl -fsS --noproxy '*' --http2 --cacert "$ca" \
    --connect-to "localhost:8080:127.0.0.1:$1" "$issuer/$2"
}

persica_admin() {
  local url="https://localhost:$1/admin/v1/$2"
  shift 2
  curl -fsS --noproxy '*' --http2 --cacert "$ca" \
    --variable "token@$lab/admin.token" \
    --expand-header 'Authorization: Bearer {{token:trim}}' "$url" "$@"
}
```

Check readiness and read the initial registration.

```sh
persica_public 8080 readyz | jq .
persica_admin 8443 clients/catalog | jq '{identifier, scopes}'
```

Expect `"status":"ready"` with `signing` and `store` both `ok`. The client `catalog` has only `openid` in its scopes.

## Add a Second Replica

Change only the listener ports. Both processes on this host share the same private directory. On separate hosts, provision the [required files](../reference/state-and-reloads.md) on every replica.

```sh
second="$lab/issuer/second.toml"
sed -e 's/^listen = "127.0.0.1:8080"/listen = "127.0.0.1:8081"/' \
    -e 's/^listen = "127.0.0.1:8443"/listen = "127.0.0.1:8444"/' \
  "$config" > "$second"
"$persica" serve --config "$second" > "$lab/second.log" 2>&1 &
second_pid=$!
```

Wait for `listening` in `"$lab/second.log"`. Check both replicas directly.

```sh
for port in 8080 8081; do
  persica_public "$port" readyz | jq .
  persica_public "$port" .well-known/openid-configuration | jq .issuer
  persica_public "$port" oauth2/jwks | jq '[.keys[].kid]'
done
```

Both must be ready and agree on `https://localhost:8080` and the signing key ID. If either fails, check [readiness](../reference/failure-analysis.md) before routing requests.

## Verify a Shared Registration

Add `profile` through the first administrative listener. Read the updated client from the second. A `PUT` replaces the client, so send all the fields you intend to keep.

```sh
persica_admin 8443 clients/catalog -X PUT --json '{
  "client_type": "web",
  "redirect_uris": ["https://catalog.example.test/callback"],
  "scopes": ["openid", "profile"],
  "audience": ["https://api.example.test"]
}' | jq .scopes
persica_admin 8444 clients/catalog | jq .scopes
```

Both responses must include `openid` and `profile`. The original TOML still lists only `openid`. PostgreSQL keeps the updated registration when either process restarts.

Continue in this shell to [rotate signing keys](rotate-signing-keys.md) or [back up and restore this database](backup-and-restore.md). Otherwise, stop here.

## Stop the Local Deployment

If both original processes are still running, stop them before stopping the database.

```sh
kill -TERM "$first_pid" "$second_pid"
wait "$first_pid"
wait "$second_pid"
```

After both have exited, stop the private cluster and print its directory.

```sh
pg_ctl -D "$lab/pg" -m fast -w stop
printf '%s\n' "$lab"
```

Check that the path identifies this exercise. Delete that directory when you no longer need its test data, keys, or backups. Exit the shell to discard the environment settings.
