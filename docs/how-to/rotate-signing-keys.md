# Rotating Signing Keys Without Downtime

This guide shows how to rotate JSON Web Signature (JWS) signing keys in `persica` under live traffic without failing active requests or invalidating unexpired tokens. The server supports `ES256` (default), `Ed25519` (RFC 9864), `ES384`, and FIPS 204 `ML-DSA` (`ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`, RFC 9881 and RFC 9964) unencrypted PKCS#8 PEM private keys. You can drive live rotations through Unix `SIGHUP` reloads or through `/admin/v1/keys/*` on the isolated `[admin]` listener.

## Key Retention Invariants

Every signing-key rollover follows three ordered stages so that relying parties cache new public keys before verification and keep verifying old tokens until expiry:

```mermaid
flowchart LR
    S1["Stage 1: Pre-Publish new key in verify_only"]
    S2["Stage 2: Promote new key to active"]
    S3["Stage 3: Retire old key from verify_only"]
    S1 -->|"Wait one JWKS cache interval"| S2
    S2 -->|"Wait until retire_at elapses"| S3
```

The following invariants govern every key rotation in `persica`:

1. **Pre-publish before signing:** Relying parties and resource servers cache `/oauth2/jwks`. Publish every replacement key in `keys.verify_only` before promoting it to `keys.active` so that verifiers hold the public key before receiving tokens signed by it.
2. **Atomic key-ring reload:** On `SIGHUP`, the server validates every mode-`0600` key file, updates PostgreSQL metadata when `[store]` is enabled, renders `/oauth2/jwks` and discovery documents, and swaps the published key ring atomically. Any validation or database error leaves the running key ring unchanged.
3. **Zero-failure in-flight signing:** During reload, the server retains private material for every configured key (`keys.active` and `keys.verify_only`). In-flight token issuance finishes cleanly while new requests switch immediately to the promoted `keys.active` key.
4. **Enforced retention floor (`retire_at`):** When a key moves from `keys.active` to `keys.verify_only`, the server sets `retire_at = deactivated_at + longest_token_lifetime`. Here `longest_token_lifetime` is the maximum of all configured access, refresh, and ID token lifetimes. Any reload or API call that removes a retiring key before `retire_at` fails closed.

## Stage One: Pre-Publish the Replacement Key

Generate the replacement key and publish its public material in `/oauth2/jwks` while continuing to sign with the current key.

1. Generate a new unencrypted PKCS#8 PEM private key (`ES256`, `Ed25519`, `ES384`, or RFC 9881 `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`) and save it at `<keys.directory>/<new-kid>.pem`. Use a distinct key identifier of 1 to 64 ASCII characters from `A-Z`, `a-z`, `0-9`, `.`, `_`, and `-`.
2. Set owner-only permissions on the new private key file:

```sh
chmod 600 <keys.directory>/<new-kid>.pem
```

3. Edit the TOML configuration file and add `<new-kid>` to `keys.verify_only` while keeping `keys.active` unchanged:

```toml
[keys]
directory = "/etc/persica/keys"
active = "2026-10-es256"
verify_only = ["2026-11-ed25519"]
```

4. Send `SIGHUP` to the running `persica` process:

```sh
kill -HUP <persica-pid>
```

5. Confirm that standard output records a `"reloaded signing keys"` JSON event naming `kid = "2026-10-es256"` and `alg = "ES256"`, and verify that `/oauth2/jwks` now publishes both keys:

```sh
curl -fsS --http2 --cacert <ca-cert> https://<issuer-host>/oauth2/jwks
```

6. Wait at least one relying-party JWKS cache interval (for example, 5 to 15 minutes) so that resource servers and relying parties refresh `/oauth2/jwks` before the new key signs tokens.

## Stage Two: Promote the Replacement Key to Active

Promote the pre-published key to `keys.active` and demote the previous active key to `keys.verify_only` so that existing tokens remain verifiable until expiry.

1. Edit the TOML configuration file to swap `keys.active` and `keys.verify_only`:

```toml
[keys]
directory = "/etc/persica/keys"
active = "2026-11-ed25519"
verify_only = ["2026-10-es256"]
```

2. Send `SIGHUP` to the running `persica` process:

```sh
kill -HUP <persica-pid>
```

3. Confirm that standard output records `"reloaded signing keys"` with the promoted key identifier (`kid`) and algorithm (`alg`, such as `"ES256"`, `"Ed25519"`, `"ES384"`, or `"ML-DSA-65"`).
4. Inspect the discovery document and confirm that `id_token_signing_alg_values_supported` lists every algorithm currently present in the key ring:

```sh
curl -fsS --http2 --cacert <ca-cert> \
  https://<issuer-host>/.well-known/openid-configuration
```

When `[store]` is enabled, `persica` records `deactivated_at` and `retire_at` in the PostgreSQL `signing_key` table during this reload so that the retention floor survives process restarts.

## Stage Three: Retire the Previous Key After Retention Elapses

Remove the old key only after every token signed by that key has expired.

1. Wait until the current wall-clock time is past `retire_at` (`deactivated_at + longest_token_lifetime`). When `[store]` is enabled, inspect `retire_at` directly in PostgreSQL:

```sh
psql "$PERSICA_DATABASE_URL" -c \
  "SELECT kid, algorithm, status, deactivated_at, retire_at FROM signing_key ORDER BY created_at;"
```

2. Remove the retired key identifier from `keys.verify_only` in the TOML configuration file:

```toml
[keys]
directory = "/etc/persica/keys"
active = "2026-11-ed25519"
```

3. Send `SIGHUP` to the running `persica` process:

```sh
kill -HUP <persica-pid>
```

4. Confirm that `"reloaded signing keys"` succeeds and that `/oauth2/jwks` no longer publishes the retired key. If `retire_at` has not yet elapsed, then the reload fails closed, logs `"signing key reload refused on SIGHUP; keeping previous key ring"`, and keeps the previous key ring active.
5. Delete the retired private key file from `<keys.directory>` after verifying that no active instance still references that key.

## Cross-Algorithm Migration Notes

`persica` publishes each supported algorithm using its canonical public JWK shape:

- `ES256`: `"kty":"EC"`, `"crv":"P-256"`, `"alg":"ES256"`, `"x"`, and `"y"`
- `ES384`: `"kty":"EC"`, `"crv":"P-384"`, `"alg":"ES384"`, `"x"`, and `"y"`
- `Ed25519` (RFC 9864): `"kty":"OKP"`, `"crv":"Ed25519"`, `"alg":"Ed25519"`, and `"x"`
- `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` (RFC 9964): `"kty":"AKP"`, `"alg":"ML-DSA-*"`, and `"pub"`

During a cross-algorithm migration (for example, between `ES256` or `ES384` and `ML-DSA-65`), `/oauth2/jwks` publishes every configured key simultaneously and `/.well-known/openid-configuration` lists every active and staged algorithm in `id_token_signing_alg_values_supported`. Confirm that every relying party and resource server supports the target algorithm (including RFC 9964 `AKP` JWKs, `SHAKE256` `at_hash` for `ML-DSA`, and `SHA-384` `at_hash` for `ES384`) before executing Stage Two.

## Rotate Signing Keys via the Administrative API

When the `[admin]` listener is enabled, you can inspect key lifecycle state and execute all three stages over HTTPS without editing TOML or sending `SIGHUP`. Private key files still live exclusively on disk in `<keys.directory>` at mode `0600` and never enter PostgreSQL.

1. Inspect the active key and retention timestamps:

```sh
curl -fsS --http2 --cacert <ca-cert> \
  -H "Authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  https://127.0.0.1:8443/admin/v1/keys
```

2. Place `<new-kid>.pem` in `<keys.directory>` with mode `0600` and stage the key into `/oauth2/jwks`:

```sh
curl -fsS --http2 --cacert <ca-cert> \
  -H "Authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"kid":"2026-11-ed25519"}' \
  https://127.0.0.1:8443/admin/v1/keys/stage
```

3. After relying parties refresh `/oauth2/jwks`, promote the staged key to active signing:

```sh
curl -fsS --http2 --cacert <ca-cert> \
  -H "Authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"kid":"2026-11-ed25519"}' \
  https://127.0.0.1:8443/admin/v1/keys/promote
```

4. After `retire_at_ms` elapses on the previous key, retire that key from `/oauth2/jwks`:

```sh
curl -fsS --http2 --cacert <ca-cert> \
  -H "Authorization: Bearer $PERSICA_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"kid":"2026-10-es256"}' \
  https://127.0.0.1:8443/admin/v1/keys/retire
```

Calling `/admin/v1/keys/retire` before `retire_at_ms` elapses returns HTTP `409` with `{"error":"retention_not_elapsed"}`. Every successful transition writes `admin_key_staged`, `admin_key_promoted`, or `admin_key_retired` to the audit log. Update `[keys]` in the TOML file to match the promoted key before the next process restart.

## Reversing a Key Rotation

If a relying party cannot verify tokens signed by the newly promoted key, then roll back without restarting the server. The exact step depends on whether `[store]` is configured.

### In-Memory Deployments

1. Keep the newly promoted key in `keys.verify_only` so that tokens already issued by that key remain valid, and restore the previous key as `keys.active`:

```toml
[keys]
directory = "/etc/persica/keys"
active = "2026-10-es256"
verify_only = ["2026-11-ed25519"]
```

2. Send `SIGHUP` to the running `persica` process:

```sh
kill -HUP <persica-pid>
```

3. Confirm that `"reloaded signing keys"` reports `kid = "2026-10-es256"` and that newly issued tokens carry `kid = "2026-10-es256"`.
4. Leave `"2026-11-ed25519"` in `keys.verify_only` until its retention window elapses, then remove that key in Stage Three.

### PostgreSQL Deployments

PostgreSQL deployments enforce one-way signing-key transitions, so the database refuses to reactivate a key identifier that already transitioned to `verify_only`. To roll back to a classical algorithm on PostgreSQL, stage and promote a fresh replacement key identifier instead:

1. Generate a fresh classical private key (for example, `2026-11-es256-rollback.pem`) at mode `0600` in `<keys.directory>`.
2. Stage that fresh key into `keys.verify_only` through Stage One (or `POST /admin/v1/keys/stage`) while keeping both the problematic key and any unexpired prior keys in `keys.verify_only`.
3. Wait one JWKS cache interval and promote the fresh key to `keys.active` through Stage Two (or `POST /admin/v1/keys/promote`), moving the problematic key into `keys.verify_only`.
4. Leave every demoted key in `keys.verify_only` until its `retire_at` deadline elapses, then retire those keys in Stage Three.

Do not delete a private key file that is still listed in `keys.active` or `keys.verify_only`, and do not remove a retiring key from `keys.verify_only` before `retire_at`. Consult [Configuration Reference](../reference/configuration.md) for `[keys]` constraints and [Managing Signing Keys, Automatic HTTPS, and Credentials](manage-keys-and-tls.md) for initial key provisioning.
