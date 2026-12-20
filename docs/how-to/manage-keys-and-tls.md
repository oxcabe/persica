# Generate Credentials and Configure HTTPS

For a private test issuer, let Persica create a signing key, an administrative credential, and a local certificate authority (CA). For a public hostname, you can [supply a certificate](#use-a-certificate-from-files) or [request one automatically](#use-automatic-certificate-management).

For multiple replicas, [initialize one issuer with PostgreSQL](deploy-with-postgresql.md). See the [Compose](../../deploy/compose/README.md) and [Kubernetes](deploy-on-kubernetes.md) guides for container deployments.

## Build the Local Binary

Run `nix develop` from the repository root. At the new prompt, build the binary and put it on the search path for this shell.

```sh
cargo build --locked -p persica-server
export PATH="$PWD/target/debug:$PATH"
persica --version
```

Expect `persica 0.1.0`. If another guide sent you here for the binary, return to that guide.

## Start With a Local CA

Leave ports `8080` and `8443` free. Create a private directory outside the checkout. Choose another name if this one already exists.

```sh
mkdir -m 700 ~/persica-local
cd ~/persica-local
umask 077
set -o noclobber
```

Initialize the issuer once. Save the raw token in `admin.token`. The server stores only a verifier and cannot recover the token later.

```sh
persica init --dir issuer --issuer https://localhost:8080 --tls internal |
  jq -er .admin.token > admin.token
```

Check that `admin.token` is nonempty. The `noclobber` option prevents the shell from overwriting an existing token. Start the server from the same directory so that its relative paths resolve correctly.

```sh
persica serve --config issuer/persica.toml
```

Leave the process running when you see `listening`. In a second terminal at the repository root, enter `nix develop`. Put the binary you built on the search path for later steps and check readiness.

```sh
export PATH="$PWD/target/debug:$PATH"
cd ~/persica-local
cp issuer/tls/ca-cert.pem .
curl -q --cacert ca-cert.pem https://localhost:8080/readyz
```

Look for `"status":"ready"`. If the check fails, [diagnose the replica](../reference/failure-analysis.md). For a proxy, require HTTP/2 over TLS 1.3 and verify the upstream certificate.

Persica renews the server certificate automatically. Give clients only `ca-cert.pem`. Keep `issuer/tls/ca-key.pem` private. The server leaves system and browser trust stores unchanged.

You can now [register a client](operate-admin-api-and-metrics.md) or test a credential change. To stop the server, press `Ctrl+C` in the first terminal. The in-memory registrations disappear. The files in `~/persica-local` remain until you remove them.

## Generate Signing Keys and Secrets

The generated deployment already has the files it needs. Choose the command for the credential you want to add. Run it from the private working directory with [`persica` on your path](#build-the-local-binary). Use fresh filenames. The `keygen` command refuses to overwrite an existing key or verifier.

### Add a Signing Key

Use the key ID as the filename stem in `keys.directory`.

```sh
persica keygen --kind signing --alg es256 --kid replacement \
  --out issuer/keys/replacement.pem
```

Creating the file leaves the active signer unchanged. Follow [key rotation](rotate-signing-keys.md) to publish it.

### Generate a DPoP Nonce Secret

```sh
persica keygen --kind dpop --out issuer/secrets/next-nonce.key
```

Provision the same secret on each replica of the issuer. Changing the secret can invalidate outstanding nonces. Coordinate the change and [handle a fresh challenge](configure-services-par-and-dpop.md#answer-the-nonce-challenge).

### Create a Client Secret

Run this command once with fresh paths. The file `web.token` contains the secret that the application needs.

```sh
umask 077
set -o noclobber
persica keygen --kind token --out issuer/secrets/web.sha256 |
  jq -er .token > web.token
```

Transfer `web.token` to the client through its secret store. Keep only the verifier, `web.sha256`, on the Persica host. See [Connect a Server-Side Web Application](connect-a-web-app.md#register-the-client).

### Create a Password Verifier

Pipe the password from your secret manager to `persica hash-password --out alice.phc`. To inspect the format without creating a usable account, generate a random password and discard it.

```sh
openssl rand -base64 32 | persica hash-password --out alice.phc
```

Keep the verifier private. Startup and reconciliation take its file path. The [administrative listener](operate-admin-api-and-metrics.md#register-clients-and-principals) takes the verifier text.

## Replace the Administrative Token

Plan how to update every caller, including reconciliation and monitoring. Review [what SIGHUP changes](../reference/state-and-reloads.md#what-sighup-changes) first. A reload can also change the signing state and renew the internal TLS certificate.

1. In the private working directory, generate a new verifier alongside the current one. Use fresh filenames.

   ```sh
   umask 077
   set -o noclobber
   persica keygen --kind token --out issuer/secrets/next-admin.sha256 |
     jq -er .token > next-admin.token
   ```

2. Check that `next-admin.token` is nonempty. Store it securely before replacing the verifier. On the local issuer, `admin.token_verifier` points to `issuer/secrets/admin-token.sha256`.

   ```sh
   mv issuer/secrets/next-admin.sha256 issuer/secrets/admin-token.sha256
   ```

3. Send `SIGHUP` to the intended Persica process through your service manager. For a local process, use `kill -HUP PID` with its process ID. Look for `reloaded administrative token verifier` in the log. A refused reload leaves the previous token active. Correct the file and retry.

4. In a copy of [`admin.curl`](operate-admin-api-and-metrics.md#connect-to-the-administrative-listener) named `next-admin.curl`, change `token@admin.token` to `token@next-admin.token`. Read the current certificate fingerprint with the new token.

   ```sh
   curl -q --config next-admin.curl https://localhost:8443/admin/v1/tls
   ```

   Expect HTTP `200` and a hexadecimal `fingerprint_sha256`. The old token must now return HTTP `401`.

Install the same verifier on every replica and reload and check each process independently. Update callers to use the new token. For the local example, replace `admin.token` with `next-admin.token` so that `admin.curl` uses the new value.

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
