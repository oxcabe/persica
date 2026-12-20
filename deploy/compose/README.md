# Running Persica with Docker Compose

Use this stack for local evaluation. PostgreSQL 18 runs in an isolated container. Persica connects through a shared Unix socket. The public listener binds to host loopback, and the administrative listener stays inside the Persica network namespace.

## Starting the Stack

Run these commands from the repository root with Docker Compose 2.20 or later. Set `PERSICA_POSTGRES_PASSWORD` before the first start to replace the local test password. Use the same value on subsequent starts. Compose stores environment variables in container metadata. Do not use production credentials.

The default issuer is `https://localhost:8080`. Set `PERSICA_PORT` to change the host port. For [Caddy](#adding-caddy), set `PERSICA_ISSUER` to the public origin before initialization. Persica binds the database to the issuer.

If you need administrative access, capture the one-time token **before** the first `up` command. The init container disables Docker logging. A subsequent initialization leaves existing credentials unchanged and cannot recover the token. Use a private directory outside the checkout and keep the token out of command arguments.

```sh
umask 077
admin=$(mktemp -d)
docker compose -f deploy/compose/compose.yaml build persica-init
docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T persica-init \
  | jq -er .admin.token > "$admin/token"
```

Start the stack and verify readiness. The server waits for initialization and database migration. The health check authenticates the local TLS certificate over HTTP/2.

```sh
docker compose -f deploy/compose/compose.yaml up --build -d --wait
docker compose -f deploy/compose/compose.yaml cp \
  persica:/var/lib/persica/state/tls/ca-cert.pem deploy/compose/ca-cert.pem
curl -fsS --http2 --cacert deploy/compose/ca-cert.pem https://localhost:8080/readyz
```

For a custom issuer, set `PERSICA_PUBLIC_HOST` to its certificate hostname and use the matching host and port in the request. To stop the stack and keep PostgreSQL, signing keys, and the local certificate authority (CA), run `docker compose -f deploy/compose/compose.yaml down`. The `--volumes` option deletes this state.

## Reconciling Local Clients and Principals

Save the [desired state](../../docs/reference/configuration.md#declarative-reconciliation) in `$admin/state.toml`. Reference any private verifier files under `/admin` and restrict their host permissions to `0600`. For the default issuer, run the same image as your host user in the server network namespace.

```sh
cp deploy/compose/ca-cert.pem "$admin/ca-cert.pem"
container=$(docker compose -f deploy/compose/compose.yaml ps -q persica)
docker run --rm --network "container:$container" \
  --user "$(id -u):$(id -g)" -w / --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --mount "type=bind,src=$admin,dst=/admin,readonly" \
  "${PERSICA_IMAGE:-persica:local}" reconcile --file /admin/state.toml \
  --admin-url https://localhost:8443 --admin-token-file /admin/token \
  --ca-bundle /admin/ca-cert.pem
```

Store the token securely before removing the temporary directory. The reconciliation container needs no database credentials or private keys.

## Adding Caddy

For local HTTPS on port 443, initialize with `PERSICA_ISSUER=https://localhost` and export the public CA as described above. Caddy verifies Persica over HTTP/2. For a local hostname, Caddy issues its own front-end certificate. Use the Caddy root CA to test the proxy.

```sh
docker compose -f deploy/compose/compose.yaml \
  -f deploy/compose/compose.caddy.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml \
  -f deploy/compose/compose.caddy.yaml cp \
  caddy:/data/caddy/pki/authorities/local/root.crt deploy/compose/caddy-ca.pem
curl -fsS --http1.1 --cacert deploy/compose/caddy-ca.pem https://localhost/readyz
```

Caddy binds to `127.0.0.1` by default. To change the bind address or ports, set `CADDY_BIND`, `CADDY_HTTP_PORT`, and `CADDY_HTTPS_PORT`. Use both Compose files for subsequent operations on the stack.
