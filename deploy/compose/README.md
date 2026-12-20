# Run Persica With Docker Compose

Use this stack for local evaluation with test data. Persica publishes its HTTPS listener on host loopback. The administrative listener stays on loopback inside the Persica container. PostgreSQL 18 shares a Unix socket with Persica.

The [database setup](bootstrap.sql) uses one database owner for migration and runtime queries. To rehearse separate roles or multiple replicas, follow [Deploy With PostgreSQL](../../docs/how-to/deploy-with-postgresql.md).

## Choose the Issuer Before Startup

Use a dedicated terminal at the repository root with a local Docker Engine for Linux containers, Docker Compose 2.20 or later, `jq`, and `curl` with TLS 1.3 and HTTP/2 support.

Check `docker context ls` and `docker info` first. If you use Rancher Desktop with Moby and its local context is named `rancher-desktop`, run `export DOCKER_CONTEXT=rancher-desktop` in this terminal. Choose an unused project name and private directory outside the checkout.

```sh
umask 077
export COMPOSE_PROJECT_NAME=persica-eval
export COMPOSE_FILE=deploy/compose/compose.yaml
admin="$HOME/.persica-eval"
```

Choose one route before you initialize the project.

- For direct access at `https://localhost:8080`, leave port `8080` free. To use another host port, set `PERSICA_PORT` before initialization.
- For [Caddy](#add-the-local-proxy) at `https://localhost`, also leave ports `80` and `443` free. Run `export PERSICA_ISSUER=https://localhost` now.

If another service uses the standard ports, choose alternate ports **before** starting the proxy project. For example, use the following settings together.

```sh
export PERSICA_PORT=28081
export CADDY_HTTP_PORT=28082 CADDY_HTTPS_PORT=28443
export PERSICA_ISSUER=https://localhost:28443
```

Persica binds the database to the issuer. Changing an environment variable cannot replace that identity. The default database password is public. If you set `PERSICA_POSTGRES_PASSWORD`, use a test value and keep it for subsequent starts. Container metadata includes the password.

## Save the One-Time Token

**Capture the administrative token before the first `docker compose up`.** The initialization container disables Docker logging. On subsequent runs, `init --if-missing` preserves the existing files and cannot recover the token.

```sh
docker compose config --quiet
docker compose build persica-init
mkdir -m 700 "$admin" &&
  docker compose run --rm --no-deps -T persica-init |
  jq -er '.admin.token | select(type == "string" and length > 0)' > "$admin/token"
```

Continue only if the commands succeed and `test -s "$admin/token"` exits with status `0`. If the directory already exists, preserve its contents. For an existing stack, reuse the saved token.

## Start the Server

Wait for the migration to finish and the server to pass its readiness check. Copy the public certificate authority (CA) certificate to the host.

```sh
docker compose up -d --wait
docker compose ps --all
docker compose cp persica:/var/lib/persica/state/tls/ca-cert.pem "$admin/persica-ca.pem"
```

Expect `persica-init` and `persica-migrate` to exit with status `0` and both `postgres` and `persica` to report `healthy`.

For direct access, check readiness at the chosen port. If you selected Caddy, continue to [the proxy setup](#add-the-local-proxy).

```sh
curl -fsS --http2 --cacert "$admin/persica-ca.pem" \
  "https://localhost:${PERSICA_PORT:-8080}/readyz"
```

Expect `"status":"ready"` and `"ok"` for both `signing` and `store`.

## Add the Local Proxy

Complete this step only if you chose the proxy URL as the issuer. The [proxy](Caddyfile) uses the exported Persica CA to verify the upstream HTTP/2 connection. It presents its own [local HTTPS certificate](https://caddyserver.com/docs/automatic-https#local-https) to clients.

```sh
export PERSICA_CA_FILE="$admin/persica-ca.pem"
chmod 644 "$PERSICA_CA_FILE"
export COMPOSE_FILE=deploy/compose/compose.yaml:deploy/compose/compose.caddy.yaml
docker compose config --quiet
docker compose up -d --wait
```

After Caddy creates its CA, copy the public certificate and verify the proxy.

```sh
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt "$admin/caddy-ca.pem"
curl -fsS --http1.1 --cacert "$admin/caddy-ca.pem" "$PERSICA_ISSUER/readyz"
```

Expect `"status":"ready"`. Keep both [Compose files](https://docs.docker.com/compose/how-tos/environment-variables/envvars/#compose_file) in `COMPOSE_FILE` for subsequent operations.

## Reconcile Test Registrations

For a first run, create a [desired registration](../../docs/reference/configuration.md#declarative-reconciliation) for one public web client. If you already have `$admin/state.toml`, preserve it and skip this example.

```sh
cat > "$admin/state.toml" <<'TOML'
[[clients]]
identifier = "catalog"
client_type = "web"
redirect_uris = ["https://catalog.example.test/callback"]
scopes = ["openid"]
audience = ["https://api.example.test"]
TOML
```

The reconciliation container joins the server network namespace and uses the Persica CA, including when Caddy is running. For registrations that require verifier files, place them in `$admin` at mode `0600` and use paths under `/admin`.

```sh
container=$(docker compose ps -q persica)
docker run --rm --network "container:$container" \
  --user "$(id -u):$(id -g)" -w / --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --mount "type=bind,src=$admin,dst=/admin,readonly" \
  "${PERSICA_IMAGE:-persica:local}" reconcile --file /admin/state.toml \
  --admin-url https://localhost:8443 --admin-token-file /admin/token \
  --ca-bundle /admin/persica-ca.pem
```

Expect `"clients_created": 1` on the first run with this file and `"clients_updated": 1` on the next. The command leaves unlisted registrations in place.

## Stop or Remove the Stack

Run [`docker compose down`](https://docs.docker.com/reference/cli/docker/compose/down/) to stop the stack and keep its named volumes. Preserve `$admin` and the project settings for the next start.

To discard an evaluation, first confirm the project name and inspect `docker compose config --volumes`. **Running `docker compose down --volumes` deletes the database, keys, and local CAs for this project.** After removing those volumes, delete only the matching test files in `$admin` and remove the empty directory.
