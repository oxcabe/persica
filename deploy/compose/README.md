# Run Persica With Docker Compose

Run Persica and PostgreSQL 18 on your machine with the [Compose file](compose.yaml). Connect directly over HTTPS or through Caddy. Both routes publish ports on host loopback only. The administrative listener stays on loopback inside the Persica container.

Use test data. The [database setup](bootstrap.sql) uses one owner for migrations and queries over a shared Unix socket. The default password is public, and container metadata includes any replacement. To try separate roles or multiple replicas, [run two replicas with PostgreSQL](../../docs/how-to/deploy-with-postgresql.md).

## Choose the Issuer Before Startup

Use a local Docker Engine for Linux containers, Docker Compose 2.20 or later, `jq`, and `curl` with TLS 1.3 and HTTP/2 support.

Start a fresh Bash or Zsh session at the repository root. Check `docker context ls` and `docker info` to confirm that Docker uses your local engine. For Rancher Desktop with Moby, you can select its context for this session with `export DOCKER_CONTEXT=rancher-desktop`.

Run the remaining commands from the Compose directory. Check for existing projects and volumes before choosing a name.

```sh
cd deploy/compose
docker compose ls --all
docker volume ls --filter label=com.docker.compose.project=persica-eval
```

Choose an unused project name and free ports. Save one of the examples below as `.env` in this directory. Preserve any existing file. [Shell settings take precedence](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/) over `.env`.

For **direct access** at `https://localhost:8080`, use these settings. Changing `PERSICA_PORT` also changes the default issuer.

```dotenv
COMPOSE_PROJECT_NAME=persica-eval
PERSICA_PORT=8080
```

For **Caddy** at `https://localhost:28443`, use this file instead. Set the issuer to the URL that clients use, including the HTTPS port. For standard ports, use `80`, `443`, and `https://localhost`.

```dotenv
COMPOSE_PROJECT_NAME=persica-eval
PERSICA_PORT=8080
CADDY_HTTP_PORT=28080
CADDY_HTTPS_PORT=28443
PERSICA_ISSUER=https://localhost:28443
```

Keep these settings for subsequent starts, including any test value you set for `PERSICA_POSTGRES_PASSWORD`. Persica binds the database to the issuer. Editing `.env` later cannot change the identity of an existing database.

## Save the One-Time Token

**Save the administrative token before the first `docker compose up`.** The initialization container disables Docker logging and Persica stores only a verifier. Running initialization again cannot recover the token. If you already initialized this project, keep the saved token and [resume the stack](#stop-or-remove-the-stack).

Validate the configuration and build the local image. The build uses the tag `persica:local`. If you need to preserve an existing image with that tag, set `PERSICA_IMAGE` in `.env` and use that tag when you reconcile registrations.

```sh
docker compose config --quiet
docker compose build persica-init
```

Save the token outside the checkout. The directory must be new. If `mkdir` fails, stop and choose another private path for this project.

```sh
umask 077
mkdir -m 700 ~/.persica-eval
```

Run initialization once. The shell settings prevent accidental replacement of the token and report failures in either command.

```sh
set -o noclobber
set -o pipefail
docker compose run --rm --no-deps -T persica-init |
  jq -er '.admin.token | select(type == "string" and length > 0)' \
  > ~/.persica-eval/token
ls -l ~/.persica-eval/token
```

Continue only if initialization succeeds and the file has a nonzero size and owner-only permissions (`-rw-------`). Keep the token private.

## Start the Server

Compose runs the migration before starting Persica. Check the exit status of both short-lived containers and the health of the running services.

```sh
docker compose up -d --wait
docker compose ps --all
```

Expect `persica-init` and `persica-migrate` to exit with status `0` and both `postgres` and `persica` to report `healthy`. Copy the public certificate authority (CA) certificate to the host.

```sh
docker compose cp persica:/var/lib/persica/state/tls/ca-cert.pem \
  ~/.persica-eval/persica-ca.pem
```

If you selected Caddy, continue to [Add the Local Proxy](#add-the-local-proxy). For direct access, verify readiness at the port you chose.

```sh
curl -fsS --noproxy '*' --http2 \
  --cacert ~/.persica-eval/persica-ca.pem https://localhost:8080/readyz
```

A ready server returns the following response.

```json
{"status":"ready","checks":{"signing":"ok","store":"ok"}}
```

## Add the Local Proxy

Complete this step only if you chose the Caddy URL as the issuer. [Caddy](Caddyfile) uses the Persica CA to verify the upstream HTTP/2 connection. Make only the public CA certificate readable by Caddy.

```sh
chmod 644 ~/.persica-eval/persica-ca.pem
```

Add these lines to `.env` now that the certificate exists. Keep both [Compose files](https://docs.docker.com/compose/how-tos/environment-variables/envvars/#compose_file) in the list for subsequent operations.

```dotenv
COMPOSE_FILE=compose.yaml:compose.caddy.yaml
PERSICA_CA_FILE=${HOME}/.persica-eval/persica-ca.pem
```

Start the proxy. Caddy creates a [local CA](https://caddyserver.com/docs/automatic-https#local-https) for the connection from your client. Copy its public certificate and use it to check the proxy URL.

```sh
docker compose config --quiet
docker compose up -d --wait
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt \
  ~/.persica-eval/caddy-ca.pem
curl -fsS --noproxy '*' --http1.1 \
  --cacert ~/.persica-eval/caddy-ca.pem https://localhost:28443/readyz
```

Expect the same readiness response as for direct access. If Caddy cannot reach Persica, check the upstream CA path and permissions before retrying.

## Reconcile Test Registrations

To register one public web client, create `~/.persica-eval/state.toml` with this content. If you already have a [desired registration file](../../docs/reference/configuration.md#declarative-reconciliation), review its contents before using it.

```toml
[[clients]]
identifier = "catalog"
client_type = "web"
redirect_uris = ["https://catalog.example.test/callback"]
scopes = ["openid"]
audience = ["https://api.example.test"]
```

Run `persica reconcile` in a temporary container that shares the server network namespace. It can reach the private listener without publishing port `8443`. Use the Persica CA even when Caddy serves the public URL.

The command uses `docker compose ps -q persica` to find the running server. It runs the client with your user and group IDs so it can read the token. The private directory mounts read-only at `/admin`. If you add verifier files, keep them at mode `0600` and use paths under `/admin`.

```sh
docker run --rm --pull never \
  --network "container:$(docker compose ps -q persica)" \
  --user "$(id -u):$(id -g)" -w / --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --mount "type=bind,src=$HOME/.persica-eval,dst=/admin,readonly" \
  persica:local reconcile --file /admin/state.toml \
  --admin-url https://localhost:8443 \
  --admin-token-file /admin/token --ca-bundle /admin/persica-ca.pem
```

Expect `"clients_created": 1` the first time and `"clients_updated": 1` on the next run. This example leaves unlisted registrations in place.

## Stop or Remove the Stack

Run [`docker compose down`](https://docs.docker.com/reference/cli/docker/compose/down/) to stop the stack and keep its named volumes. Preserve `.env` and `~/.persica-eval`. To resume, run `docker compose up -d --wait` in the same directory.

**Running `docker compose down --volumes` deletes the database, keys, and local CAs for this project.** To discard an evaluation, first confirm the project name and inspect `docker compose config --volumes`. After removing those volumes, delete only the matching test files and remove the empty private directory.
