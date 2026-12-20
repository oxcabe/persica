# Managing Signing Keys, Automatic HTTPS, and Credentials

This guide shows how to initialize a non-fixture deployment, provision signing keys and password verifiers, configure TLS 1.3 transport modes (`files`, `internal`, or `acme`), and run the local container stack. Follow these procedures before exposing any deployment to a network.

## Scaffolding a Non-Fixture Deployment

Use `persica init` to create a fresh deployment directory with owner-only (`0700`) secret subdirectories, mode-`0600` keys and verifiers, and a matching `persica.toml` without touching a database or external tools:

```sh
persica init \
  --dir ./persica-data \
  --issuer https://localhost:8080 \
  --listen 127.0.0.1:8080 \
  --tls internal
```

1. Save the single-display administrative bearer token printed in the JSON summary, because the server writes only its SHA-256 verifier to disk.
2. Start the server with the generated configuration:

```sh
persica serve --config ./persica-data/persica.toml
```

3. Read the `"ca_certificate"` path from the `"listening"` JSON record and verify liveness against the exported local Root CA certificate:

```sh
curl -fsS --http2 --cacert ./persica-data/tls/ca-cert.pem \
  https://localhost:8080/healthz
```

Pass `--store postgres` to generate a `[store]` block using `store.url_env` (`PERSICA_DATABASE_URL`) alongside the generated mode-`0600` `secrets/dpop-nonce.key`. Pass `--tls acme --store postgres` to also generate a mode-`0600` `secrets/acme-storage.key`. Pass `--if-missing` in container entry points to exit `0` without modifying an existing directory.

## Provisioning Signing Keys and Secrets

The server loads unencrypted PKCS#8 PEM private keys from `<keys.directory>/<kid>.pem` for `keys.active` and optional `keys.verify_only`, leaving all other files in `keys.directory` untouched. Supported signing algorithms are ECDSA P-256 (`ES256`), `Ed25519` (RFC 9864), ECDSA P-384 (`ES384`), and FIPS 204 `ML-DSA` (`ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`).

Generate individual mode-`0600` keys and verifiers offline with `persica keygen` (which opens target paths with `O_CREAT | O_EXCL` and refuses to overwrite existing files):

```sh
persica keygen --kind signing --alg mldsa65 --kid 2026-mldsa --out ./keys/2026-mldsa.pem
persica keygen --kind dpop --out ./secrets/dpop-nonce.key
persica keygen --kind token --out ./secrets/admin-token.sha256
```

You can also generate PKCS#8 signing keys externally with OpenSSL 3.5+ (`openssl genpkey -algorithm ML-DSA-65 -out <path>`) and run `chmod 600 <path>`. For `ML-DSA`, the loader accepts RFC 9881 `seed` and OpenSSL 3.5+ `both` encodings, refuses seedless `expandedKey`-only keys, and signs with FIPS 204 hedged randomness.

Set `keys.accept_fixture_key = false` (or omit that field) in every networked deployment. The server refuses any private key file whose mode grants group or world permissions. The single waiver (`keys.accept_fixture_key = true`) applies exclusively to the committed development fixture thumbprint `4jDhvRcwTVeYWd5Pjua_aIgr9yjSalPtQejD_11TkQM`.

To rotate `admin.token_verifier` without restarting a running server, generate a replacement mode-`0600` verifier with `persica keygen --kind token --out <path>`, update the configured verifier file (or `admin.token_verifier` path), and send Unix `SIGHUP` (`kill -HUP <persica-pid>`). On success, `persica` swaps the active verifier atomically, logs `"reloaded administrative token verifier"`, and persists `admin_token_verifier_reloaded`. If the replacement file is missing, malformed, or carries shared permissions, the reload fails closed and keeps the previous verifier active.

## Managing Principal Password Verifiers

Each `[[principals.accounts]]` entry names a mode-`0600` `verifier` file holding one Argon2id PHC string within accepted parameter bounds. Generate verifiers offline with `persica hash-password`, which reads the password from standard input into a zeroizing buffer and never accepts a password flag on the command line:

```sh
printf '%s\n' 'replace-with-strong-password' | \
  persica hash-password --out ./secrets/alice.phc
```

To manage clients and principals declaratively against a running server without granting database access, run `persica reconcile --file <state.toml> --admin-url <https://...> --admin-token-file <token-file> [--ca-bundle <pem>] [--prune]`. See [Deploying on Kubernetes at Cloud Scale](deploy-on-kubernetes.md) for a complete declarative reconciliation workflow.

Set `principals.accept_fixture_credential = false` (or omit that field) for every networked deployment. The committed development verifier (`fixtures/credentials/demo.phc`) is public material and applies only to local fixture runs.

## Configuring Transport Modes and Automatic HTTPS

The listener serves TLS 1.3 with ALPN `h2` exclusively and prefers RFC 10024 hybrid post-quantum key exchange (`X25519MLKEM768` first, `SecP384r1MLKEM1024` second, and classical fallback). Choose one of three closed `[tls]` modes.

### Mode 1: Operator-Managed Files (`tls.mode = "files"`)

Use `tls.mode = "files"` (the default when `tls.mode` is omitted) when you manage PEM files externally or consume certificates from Kubernetes `cert-manager`:

```toml
[tls]
mode = "files"
certificate = "/etc/persica/tls/tls.crt"
key = "/etc/persica/tls/tls.key"
reload_interval_seconds = 30
```

1. Place the PEM certificate chain (leaf first) at `tls.certificate` and the matching mode-`0600` PKCS#8 `P-256`, `P-384`, or `Ed25519` key at `tls.key`.
2. Omit `tls.accept_fixture_key` (or set it to `false`). The fixture waiver applies exclusively to the committed development transport key thumbprint `FAYBEv_u0khnYEC7FJscaWsiUqEnLevzStDkk4EDCIg`.
3. Rotate certificates without dropping active HTTP/2 connections in any of three ways:
   - Set `tls.reload_interval_seconds` (`1` to `86400`) so a supervised background watcher reloads atomically whenever the certificate or key modification time changes.
   - Send Unix `SIGHUP` (`kill -HUP <persica-pid>`).
   - Call `POST /admin/v1/tls/reload` on the isolated `[admin]` listener.

If replacement files are unreadable, carry shared permissions, do not match, or fall outside their validity window, the reload fails closed and keeps the previous valid certificate active. Verify the active leaf SHA-256 fingerprint and expiry through `GET /admin/v1/tls` and Prometheus `/metrics` (`persica_tls_certificate_not_after_timestamp_seconds` and `persica_tls_certificate_reloads_total`).

### Mode 2: Embedded Local PKI (`tls.mode = "internal"`)

Use `tls.mode = "internal"` for local development, private networks, or Compose stacks where you want zero-touch HTTPS without external tools:

```toml
[tls]
mode = "internal"
storage_dir = "./persica-data/tls"
leaf_lifetime_seconds = 604800
key_type = "p256"
```

At startup, `persica` creates `storage_dir` at mode `0700`, generates or loads a persistent local Root CA (`ca-cert.pem` and mode-`0600` `ca-key.pem`), signs a short-lived `P-256` or `P-384` leaf certificate matching `server.issuer`, and renews that leaf automatically after two thirds of its lifetime. The server never modifies host operating system or browser trust stores; pass `--cacert <storage_dir>/ca-cert.pem` to clients explicitly. Sending `SIGHUP` or calling `POST /admin/v1/tls/reload` forces an immediate leaf rotation.

### Mode 3: Built-In Pure-Rust ACME (`tls.mode = "acme"`)

Use `tls.mode = "acme"` for automatic public or private-CA HTTPS over port `443` with zero cleartext port-80 listener and zero HTTP/1.1 parser. The built-in ACME adapter implements RFC 8555 over HTTP/2, RFC 8737 `TLS-ALPN-01` on the public listener alone, and RFC 9773 ACME Renewal Information (ARI) with a two-thirds lifetime fallback.

Single-node deployment (`[store]` omitted) persists account and certificate state in a mode-`0700` `storage_dir`:

```toml
[tls]
mode = "acme"
directory_url = "https://acme-v02.api.letsencrypt.org/directory"
contact_email = "ops@example.com"
key_type = "p256"
storage_dir = "/var/lib/persica/acme"
accept_terms_of_service = true
```

Multi-replica PostgreSQL deployment (`[store]` present) encrypts ACME private keys at the application layer (`AES-256-GCM` with `HKDF-SHA256` and AAD bound to `(issuer, table, key)`) using a shared mode-`0600` 32-byte base64url master key file (`tls.storage_key_file`) and coordinates renewals with atomic compare-and-swap leases:

```toml
[tls]
mode = "acme"
directory_url = "https://acme-v02.api.letsencrypt.org/directory"
contact_email = "ops@example.com"
key_type = "p256"
storage_key_file = "/etc/persica/secrets/acme-storage.key"
accept_terms_of_service = true
poll_interval_seconds = 300
```

- Generate `acme-storage.key` once with `persica keygen --kind dpop --out /etc/persica/secrets/acme-storage.key` and distribute that mode-`0600` file to every replica.
- For private ACME servers (such as `step-ca` or Pebble), set `tls.ca_bundle` to the CA PEM path; otherwise `persica` validates outbound ACME HTTPS connections against built-in `webpki-roots`.
- The public listener handles `acme-tls/1` validation probes directly in `LazyConfigAcceptor` and closes validation streams immediately without reaching HTTP handlers. Any replica can answer probes for an order started by another replica through the encrypted `acme_challenge` table.
- HTTP-01 and DNS-01 challenges are omitted intentionally. If you terminate TLS at an external L7 proxy or require wildcard DNS-01 certificates, use `tls.mode = "files"` with `reload_interval_seconds` or the fronting Caddy overlay.

## Running the Container and Local Compose Stack

The repository provides a shell-free distroless [Containerfile](../../Containerfile) (nonroot UID `65532`), a reproducible Linux Nix OCI image (`nix build .#persica-oci` on `x86_64-linux` or `aarch64-linux`), hardened Kubernetes Kustomize manifests (see [Deploying on Kubernetes at Cloud Scale](deploy-on-kubernetes.md)), and a one-command Compose stack in [deploy/compose/compose.yaml](../../deploy/compose/compose.yaml) that starts PostgreSQL 18, runs `persica init --if-missing` and `persica migrate`, and serves `persica` with `tls.mode = "internal"`:

```sh
docker compose -f deploy/compose/compose.yaml up --build -d
docker compose -f deploy/compose/compose.yaml cp \
  persica:/var/lib/persica/state/tls/ca-cert.pem deploy/compose/ca-cert.pem
curl -fsS --http2 --cacert deploy/compose/ca-cert.pem https://localhost:8080/healthz
```

To place Caddy in front of `persica` for external automatic HTTPS over TLS 1.3 and HTTP/2 upstream, layer [deploy/compose/compose.caddy.yaml](../../deploy/compose/compose.caddy.yaml) after exporting `deploy/compose/ca-cert.pem`:

```sh
docker compose -f deploy/compose/compose.yaml \
  -f deploy/compose/compose.caddy.yaml up -d
```

That overlay mounts only the exported public `deploy/compose/ca-cert.pem` read-only into Caddy and never mounts the private `persica_data` volume.

## Configuring Probes and Fronting Proxies

Because the listener accepts only TLS 1.3 with ALPN `h2`, verify that health probes and ingress proxies negotiate HTTP/2 over TLS. Kubernetes HTTPS `httpGet` probes reach `/healthz` and `/readyz` because the default kubelet probe transport negotiates `h2` through ALPN:

```yaml
livenessProbe:
  httpGet: { path: /healthz, port: 8080, scheme: HTTPS }
  periodSeconds: 10
startupProbe:
  httpGet: { path: /healthz, port: 8080, scheme: HTTPS }
  failureThreshold: 30
```

If a kubelet disables HTTP/2 support, then the TLS ALPN handshake fails. Use a `tcpSocket` probe as a fallback in that environment.

## Reversing Key, Certificate, or Credential Changes

Rollback depends on which material changed:

1. **File-mode transport certificates:** Restore the previous `tls.certificate` and mode-`0600` `tls.key` files and send `SIGHUP`, wait for `reload_interval_seconds`, or call `POST /admin/v1/tls/reload`. Confirm via `GET /admin/v1/tls` that the previous SHA-256 fingerprint is active again.
2. **Internal or ACME TLS mode:** Switch `[tls]` back to `mode = "files"` with your verified certificate and mode-`0600` key paths and restart `persica`.
3. **Signing keys:** Follow the staged rollback steps in [Rotating Signing Keys Without Downtime](rotate-signing-keys.md) so that the previous signing key stays published in `/oauth2/jwks` until all issued tokens expire.
4. **Administrative token verifier:** Restore the previous mode-`0600` `admin.token_verifier` file, send Unix `SIGHUP`, and verify authentication against `GET /admin/v1/keys`.
5. **Configuration or principal verifiers:** Restore the previous TOML configuration file and mode-`0600` verifier files, restart `persica`, and confirm that `/readyz` returns HTTP `200`.

Consult [Configuration Reference](../reference/configuration.md) for the complete CLI, `[tls]` mode, and startup refusal tables.
