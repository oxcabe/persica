# Local Server Quickstart

This tutorial guides developers and operators through starting Persica locally with the committed development configuration. The steps cover entering the development environment, starting the TLS 1.3 HTTP/2 listener, checking liveness, readiness, discovery metadata, and the public key set, and stopping the server cleanly. You need a local checkout of this repository and either Nix or the pinned Rust toolchain.

## Prerequisites and Environment Setup

Before you start `persica`, prepare a shell with the pinned Rust 1.94.1 toolchain from [rust-toolchain.toml](../../rust-toolchain.toml) and a `curl` binary that supports TLS 1.3 and HTTP/2. Choose one of the following environment options from the repository root:

- **Nix development shell:** Run `nix develop` to enter a reproducible shell that provides the pinned Rust `1.94.1` toolchain and `curl` with TLS 1.3 and HTTP/2 support. See [Contributing Guide](../../CONTRIBUTING.md#development-environment) for the complete contributor toolchain.
- **Host toolchain:** Confirm that `rustc --version` reports `1.94.1` and that `curl --version` lists HTTP/2 support.

This tutorial uses [config/example.toml](../../config/example.toml), which configures in-memory storage, the committed development signing key (`fixtures/keys/es256-fixture.pem`), the committed development TLS certificate (`fixtures/tls/dev-certificate.pem`), two sample clients (`sample-app` and `sample-confidential`), and one development account (`demo` with password `demo-password-for-development`). Those fixture credentials are public material and apply only to local development.

## Starting the Local Server

Start `persica` from the repository root with the locked workspace dependency graph and the sample configuration file:

```sh
cargo run -p persica-server --locked -- serve --config config/example.toml
```

Use the exact same command inside `nix develop` or on a host toolchain. At startup, the process reads [config/example.toml](../../config/example.toml), loads the TLS certificate pair, signing key, and `demo` password hash, caches the discovery document and key set, and binds `127.0.0.1:8080`.

When startup succeeds, the server prints one structured JSON record with `"message":"listening"` to standard output. Verify that this record reports `"address":"127.0.0.1:8080"`, `"issuer":"https://127.0.0.1:8080"`, `"key":"es256-fixture"`, `"store":"memory"`, `"alpn":"h2"`, and `"tls":"TLSv1.3"`. Leave this terminal open while you run the verification commands in a second terminal.

## Checking Liveness and Readiness

The listener serves TLS 1.3 with ALPN `h2` exclusively and offers no cleartext or HTTP/1.1 mode. Because no operating system trust store holds `fixtures/tls/dev-certificate.pem`, pass `--cacert fixtures/tls/dev-certificate.pem` on every `curl` command and pass `--http2` to state the protocol requirement explicitly.

1. Check process liveness at `/healthz` from a second terminal in the repository root:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/healthz
```

Verify that the server returns HTTP `200` with `{"status":"ok"}`. This response confirms that the process is running and accepts TLS 1.3 HTTP/2 connections.

2. Check signing readiness at `/readyz`:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/readyz
```

Verify that the server returns HTTP `200` with `{"status":"ready","checks":{"signing":"ok"}}`. Because `[store]` is absent in [config/example.toml](../../config/example.toml), the readiness document reports signing readiness alone.

## Reading Discovery Metadata and Key Sets

Clients read the server metadata documents and public signing keys before starting an OAuth 2.1 authorization flow. Run the following checks from the second terminal.

1. Fetch both well-known discovery endpoints:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/.well-known/oauth-authorization-server
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/.well-known/openid-configuration
```

Verify that both commands return HTTP `200` with identical JSON documents naming `https://127.0.0.1:8080` as `issuer` and advertising `/oauth2/authorize`, `/oauth2/token`, and `/oauth2/jwks`.

2. Fetch the JSON Web Key Set at `/oauth2/jwks`:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/oauth2/jwks
```

Verify that the server returns HTTP `200` with one ECDSA P-256 public key whose `kid` equals `es256-fixture` and whose `alg` equals `ES256`. The response carries only public coordinates and never exposes private key fields.

## Completing the Interactive Browser Flow

After the local server responds to discovery and key set requests, you can complete an interactive authorization-code flow with PKCE in a browser. Follow the step-by-step walkthrough in [Sample Browser Client](../../examples/browser-client/README.md) to trust `fixtures/tls/dev-certificate.pem` locally, serve `examples/browser-client/` on `http://127.0.0.1:5173`, sign in as `demo`, approve consent for `sample-app`, and inspect the signed ES256 access token.

The sample client in `examples/browser-client/` is a development tool for local inspection. Do not adapt that sample into a production client without a security review.

## Stopping the Local Server

Return to the terminal running `persica` and press `Ctrl+C` to send `SIGINT`, or send `SIGTERM` with `kill`. The server stops accepting new connections, lets in-flight requests complete within 5 seconds, prints a JSON `"stopped"` record, and exits with status `0`.

## Next Documentation Steps

Continue exploring operations and specifications with the following guides:

- [Managing Signing Keys, Automatic HTTPS, and Credentials](../how-to/manage-keys-and-tls.md) shows how to scaffold a non-fixture deployment with `persica init`, enable embedded `internal` or `acme` automatic HTTPS, and run the Compose stack.
- [Deploying with PostgreSQL Persistence](../how-to/deploy-with-postgresql.md) explains how to persist sessions, parked requests, lockout windows, and grants across restarts.
- [Configuration Reference](../reference/configuration.md) lists every CLI argument, TOML configuration field, and startup refusal rule.
- [HTTP Endpoints Reference](../reference/http-endpoints.md) specifies every implemented route, security header, cookie attribute, and resource bound.
- [Documentation Hub](../README.md) maps all architecture, design, and operational documents in this repository.
