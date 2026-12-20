# Persica Command-Line Reference

The `persica` binary provides seven commands.

- **Prepare files offline** with [`init`](#initialize-a-deployment), [`keygen`](#generate-keys-and-verifiers), and [`hash-password`](#hash-a-password).
- **Bring up a server** with [`migrate`](#migrate-a-database) for PostgreSQL and [`serve`](#start-the-server) for either storage mode.
- **Contact a running server** with [`probe`](#probe-the-local-server) and [`reconcile`](#reconcile-registrations).

## Run the Local Binary

From the repository root, enter the [development shell](../../CONTRIBUTING.md#development-environment) with `nix develop`. Build the binary and put the debug directory on the search path for this shell.

```sh
cargo build --locked \
  -p persica-server --bin persica
export PATH="$PWD/target/debug:$PATH"
persica --version
persica --help
```

With a custom Cargo target directory, replace `$PWD/target` with that directory. Repeat the `export` in each shell. [Contributor checks](../../CONTRIBUTING.md) use the separate `cargo xtask` command.

Run the examples in a fresh private directory **outside the checkout**. Keep the same working directory across commands and shells. Persica resolves relative paths in TOML from the working directory of the process. Use absolute paths if a service manager starts it elsewhere.

## Output and Exit Status

`--help` prints usage and `--version` prints the binary name and version. Both exit without reading configuration. Options that take values accept either `--option value` or `--option=value`. Supply each option once.

- **Exit 0** indicates success. For `serve`, this means a clean shutdown. For `probe`, it means the specified endpoint returned HTTP `200` within the limits below.
- **Exit 1** indicates a command error. Check standard error for a message beginning with `persica:`. Common causes include unknown arguments, duplicate options, missing values, invalid configuration, and unavailable files or services.

Standard output carries command results or [structured server logs](observability.md#startup-and-migration-log-records). **Protect the output of `init` and `keygen --kind token`.** Each prints a newly generated bearer token once. Save the token in a secret store and keep it out of shared logs.

## Initialize a Deployment

`persica init` requires `--dir` and `--issuer`. Choose a fresh directory and the exact public [issuer](configuration.md#server-settings) that clients will use. This command works offline.

The example uses `jq` from the development shell to save the one-time token for [reconciliation](#reconcile-registrations). Run it once in a directory with no `admin.token` file.

```sh
umask 077
persica init \
  --dir ./persica-data \
  --issuer https://localhost:8080 |
  jq -er .admin.token > admin.token
```

- `--listen` sets the public socket. The default is `127.0.0.1:8080`. Changing the issuer alone leaves this address unchanged.
- `--store` accepts `memory` (default) or `postgres`. PostgreSQL mode configures `PERSICA_DATABASE_URL`. [Migrate the database](#migrate-a-database) separately.
- `--tls` accepts `internal` (default), `files`, or `acme`. Internal TLS creates the local CA at first startup. For `files`, supply `tls/cert.pem` and `tls/key.pem` under the deployment directory.
- `--key-alg` selects the initial [signing algorithm](#generate-keys-and-verifiers). The default is `es256`.
- `--if-missing` returns `"status": "already_initialized"` if `persica.toml` exists. It skips file creation and does not check or repair the existing installation.

**Before starting in ACME mode**, review the [directory URL and CA terms](configuration.md#automatic-certificate-management). The generated configuration already sets `accept_terms_of_service = true`.

The command writes `persica.toml`, a signing key in `keys/`, and a DPoP nonce key and administrative token verifier in `secrets/`. ACME with PostgreSQL adds `secrets/acme-storage.key`. The generated administrative listener uses `127.0.0.1:8443`. The JSON summary includes `admin.token`, the raw token. The verifier on disk cannot substitute for it.

Use private directories (mode `0700`). Provisioning commands create secret files with mode `0600` and refuse to overwrite existing files.

## Generate Keys and Verifiers

`persica keygen` requires `--kind` and `--out`. Choose a new output path. Creating a file leaves the running server unchanged.

```sh
persica keygen --kind signing \
  --alg es256 --kid next \
  --out ./persica-data/keys/next.pem
```

- `signing` writes an unencrypted PKCS#8 PEM key. The JSON result includes the public `jwk`, `thumbprint`, and `kid`. Set `--kid` to a [key identifier](configuration.md#signing-keys) or let Persica derive one. Match the filename to the identifier before [rotating the key](../how-to/rotate-signing-keys.md).
- `dpop` writes a 32-byte nonce key encoded as unpadded base64url.
- `token` writes a SHA-256 verifier for an administrative token or a client secret. The JSON field `token` contains the raw value.

Only `signing` accepts `--alg` and `--kid`. The algorithm options `keygen --alg` and `init --key-alg` accept these spellings.

| Algorithm | Accepted values |
| --- | --- |
| ES256 (default) | `es256`, `ES256` |
| ES384 | `es384`, `ES384` |
| Ed25519 | `ed25519`, `Ed25519` |
| ML-DSA-44 | `mldsa44`, `ml-dsa-44`, `ML-DSA-44` |
| ML-DSA-65 | `mldsa65`, `ml-dsa-65`, `ML-DSA-65` |
| ML-DSA-87 | `mldsa87`, `ml-dsa-87`, `ML-DSA-87` |

## Hash a Password

`persica hash-password` reads standard input through EOF. It strips one final LF or CRLF and accepts 1 to 512 remaining bytes. Supply a private input file or pipe the password from a secret manager.

```sh
persica hash-password --out \
  ./persica-data/secrets/river.phc \
  < ./password.txt
```

Without `--out`, the command prints the Argon2id PHC verifier to standard output. Match the costs to the server's [password verification settings](configuration.md#password-verification).

| Option | Default | Range |
| --- | --- | --- |
| `--memory-kib` | `19456` | 19456 to 65536 KiB |
| `--time-cost` | `2` | 2 to 16 passes |
| `--parallelism` | `1` | 1 to 8 lanes |

## Migrate a Database

`persica migrate` requires `--config` and a [PostgreSQL store](configuration.md#postgresql-storage). Connect as the migration owner. The default in-memory configuration from `init` omits this table.

```sh
persica migrate --config \
  ./persica-data/persica.toml
```

The command checks the migration history and issuer, applies pending migrations, and binds a new store to the issuer. A successful repeat with no changes logs `"newly_applied":0`. [Grant runtime access](../how-to/deploy-with-postgresql.md#grant-runtime-access) and switch the database connection to the application role before serving.

## Start the Server

`persica serve` requires `--config`. Omitting the verb selects `serve`, so `persica --config=./persica-data/persica.toml` has the same effect.

```sh
persica serve --config \
  ./persica-data/persica.toml
```

The command loads the [server configuration](configuration.md), opens the listeners, and runs in the foreground. It never applies migrations. Check the `listening` record, then [probe readiness](#probe-the-local-server) from another shell. Send `SIGINT` or `SIGTERM` to stop. On Unix, `SIGHUP` reloads [selected settings](state-and-reloads.md).

## Probe the Local Server

`persica probe` requires an HTTPS `--url` with an explicit nonzero port and a PEM `--ca-bundle`. Use `/readyz` for readiness or `/healthz` for liveness. Omit credentials, query, and fragment.

```sh
persica probe \
  --url https://localhost:8080/readyz \
  --ca-bundle \
  ./persica-data/tls/ca-cert.pem
```

The probe always connects to `127.0.0.1` on the given port. The URL host supplies the TLS identity and HTTP authority. The TLS 1.3 and HTTP/2 exchange has a 2-second timeout and a 4096-byte response body limit. Success produces no output.

## Reconcile Registrations

`persica reconcile` applies a [desired-state TOML file](configuration.md#declarative-reconciliation) through the running [administrative API](admin-api.md). It needs no database credentials.

```sh
persica reconcile \
  --file ./state.toml \
  --admin-url https://localhost:8443 \
  --admin-token-file ./admin.token \
  --ca-bundle \
  ./persica-data/tls/ca-cert.pem
```

- `--file` is required. The maximum size is 1 MiB.
- `--admin-url` is required. Supply an HTTPS origin up to 2048 bytes with an empty path or `/`. Omit user information, query, and fragment. The default port is 443.
- `--admin-token-file` is required. Supply the raw token in an owner-only file. Omit the `Bearer` prefix.
- `--ca-bundle` supplies a PEM trust bundle up to 1 MiB in place of the built-in roots. Use it with the local CA.
- `--prune` enables deletion of unlisted entries in declared collections. Check the [omission and deletion rules](configuration.md#declarative-reconciliation) before enabling it.

Each request has a 15-second deadline and a 1 MiB response limit. The JSON summary counts creations, updates, and deletions by collection. An update count indicates a successful replacement request, even if the data already matched. Earlier writes persist if a later request fails.
