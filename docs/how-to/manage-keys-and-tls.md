# Generate Credentials and Configure HTTPS

Use a fresh issuer for local evaluation. The steps below create its signing key, administrative token, and private certificate authority (CA). For a replicated deployment, start with [PostgreSQL](deploy-with-postgresql.md). For containers, follow the [Compose guide](../../deploy/compose/README.md) or [Kubernetes guide](deploy-on-kubernetes.md).

## Build the Local Binary

In a dedicated terminal at the repository root, run `nix develop`. Wait for the prompt, then put the local build on this shell's search path.

```sh
cargo build --locked -p persica-server
export PATH="$PWD/target/debug:$PATH"
persica --version
```

Expect `persica 0.1.0`. Stay in this shell. If another guide sent you here for the binary, return to that guide now.

## Start With a Local CA

Leave `8080` and `8443` free. Create a private directory and capture the one-time token.

```sh
umask 077
trial=$(mktemp -d)
persica init --dir "$trial" --issuer https://localhost:8080 --tls internal |
  jq -er .admin.token > "$trial/admin.token"
```

Check that `test -s "$trial/admin.token"` succeeds. The server stores only a verifier. Running `init --if-missing` again with an existing configuration cannot recover the token.

```sh
persica serve --config "$trial/persica.toml" > "$trial/server.log" 2>&1 &
server_pid=$!
```

Wait for `listening` in `"$trial/server.log"`. The entry names the public CA certificate. Verify readiness and liveness.

```sh
ca="$trial/tls/ca-cert.pem"
persica probe --url https://localhost:8080/readyz --ca-bundle "$ca"
curl -fsS --noproxy '*' --http2 --cacert "$ca" https://localhost:8080/healthz
```

Expect `probe` to exit successfully and `curl` to return `{"status":"ok"}`. The probe connects to `127.0.0.1` and verifies the certificate against the URL host. For a proxy, require HTTP/2 over TLS 1.3 and verify the upstream certificate. Use `/readyz` before routing traffic.

In `internal` mode, Persica keeps the CA and its private key in `tls.storage_dir`. It renews the server certificate automatically. Give clients only `ca-cert.pem` and protect `ca-key.pem`. Persica leaves system and browser trust stores unchanged.

## Provisioning Signing Keys and Secrets

The generated deployment already has the files it needs. To prepare additional credentials, use fresh paths. `keygen` writes owner-only files and refuses to replace an existing file.

```sh
persica keygen --kind signing --alg es256 --kid replacement \
  --out "$trial/keys/replacement.pem"
persica keygen --kind dpop --out "$trial/secrets/next-nonce.key"
persica keygen --kind token --out "$trial/secrets/web.sha256" |
  jq -er .token > "$trial/web.token"
```

- **Signing key.** Keep `replacement.pem` in `keys.directory`. Creating it leaves the active signer unchanged. Follow [key rotation](rotate-signing-keys.md) to publish it. The filename stem must match the key ID.
- **DPoP nonce secret.** Provision the same secret on each replica of the issuer. Changing the secret can invalidate outstanding nonces. Coordinate the change and [handle a fresh challenge](configure-services-par-and-dpop.md#answer-the-nonce-challenge).
- **Client secret.** Give the raw `web.token` to the confidential client through its secret store. Use only `web.sha256` as the verifier on the Persica host. See [Connect a Server-Side Web Application](connect-a-web-app.md#register-the-client).

For a principal, pipe the password to `hash-password` on standard input. This exercise discards the random password. Use the Argon2id verifier only to inspect the file format.

```sh
openssl rand -base64 32 | persica hash-password --out "$trial/secrets/alice.phc"
```

For a usable account, supply the chosen password through your secret manager. Keep the verifier path in startup or reconciliation input. Use the [administrative listener](operate-admin-api-and-metrics.md#register-clients-and-principals) to update an existing database entry.

## Replace the Administrative Token

On the disposable server, prepare a replacement verifier and send `SIGHUP`. Check the [other effects of this signal](../reference/state-and-reloads.md#what-sighup-changes) first. In particular, it can also change the signing state and renew the internal TLS certificate.

```sh
persica keygen --kind token --out "$trial/secrets/next-admin.sha256" |
  jq -er .token > "$trial/next-admin.token"
test -s "$trial/next-admin.token" &&
  mv "$trial/secrets/next-admin.sha256" "$trial/secrets/admin-token.sha256" &&
  kill -HUP "$server_pid"
```

Wait for `reloaded administrative token verifier` in the log. Read the live TLS certificate fingerprint with the new token.

```sh
curl -fsS --noproxy '*' --http2 --cacert "$ca" \
  --variable "token@$trial/next-admin.token" \
  --expand-header 'Authorization: Bearer {{token:trim}}' \
  https://localhost:8443/admin/v1/tls | jq .fingerprint_sha256
```

Expect a hexadecimal fingerprint. A refused verifier reload leaves the previous token active. Correct the file and retry. In a deployment, update every caller, including reconciliation and monitoring. Check each replica independently.

## Stop the Local Trial

Stop the process and check the printed path before deleting the private directory. Exit this shell when finished.

```sh
kill -TERM "$server_pid"
wait "$server_pid"
printf '%s\n' "$trial"
```

## Use a Certificate From Files

Use `files` mode when an external service supplies certificates or a proxy terminates public TLS. Replace the existing `[tls]` table before startup. Use the actual paths on the server.

```toml
[tls]
mode = "files"
certificate = "/etc/persica/tls/tls.crt"
key = "/etc/persica/tls/tls.key"
reload_interval_seconds = 30
```

1. Place the PEM chain in `tls.certificate`, leaf first. Supply a matching PKCS#8 P-256, P-384, or Ed25519 private key. Use mode `0600` or read-only `0400` and make sure the server account can read it.
2. To replace the pair, install both files and wait for the polling interval or call `POST /admin/v1/tls/reload` on each replica. A failed reload keeps the last accepted certificate.
3. Compare the expected fingerprint and expiry with `GET /admin/v1/tls`. Verify a new connection through the actual proxy or client. For Kubernetes, [refresh pod credentials](deploy-on-kubernetes.md#refresh-pod-credentials) before checking the fingerprint.

## Use Automatic Certificate Management

Use `acme` mode when the CA can reach the public listener on port `443` for [TLS-ALPN-01](https://www.rfc-editor.org/rfc/rfc8737.html#section-3). A load balancer must pass the challenge handshake through to Persica. Persica does not implement HTTP-01 or DNS-01.

1. For a new deployment, select `--tls acme` at initialization. **Review the CA and its terms before starting the server.** The generated file selects `https://acme-v02.api.letsencrypt.org/directory` and sets `accept_terms_of_service = true`. For a private CA, set `directory_url` and the trusted `ca_bundle`.
2. Without PostgreSQL, protect the account and certificate files in `tls.storage_dir`. With `--store postgres`, initialization creates `secrets/acme-storage.key`. Provision the same storage key on all replicas. Keep a separate protected copy for [recovery](../reference/state-and-reloads.md#files-to-preserve).
3. Confirm that the actual certificate covers the issuer hostname. Monitor expiry and verify renewal on every replica. ACME manages the leaf automatically. A file reload cannot force an ACME renewal.

For supported key algorithms, file formats, and startup errors, see [Server Configuration](../reference/configuration.md).
