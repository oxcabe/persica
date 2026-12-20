# Persica Identity Provider

[![License](https://img.shields.io/badge/license-Apache--2.0-5B5751?style=flat)](LICENSE)
[![Rust MSRV](https://img.shields.io/badge/rust-1.94%2B-5B5751?style=flat)](Cargo.toml)
[![Unsafe Code](https://img.shields.io/badge/unsafe-forbid-5B5751?style=flat)](Cargo.toml)

Persica is a self-hosted identity provider for browser users, backend services, and automated workloads. One binary serves a [restricted OAuth and OpenID Connect profile](docs/reference/conformance-profile.md) with headless administration.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/overview-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/overview-light.svg">
  <img src="docs/assets/overview-light.svg" alt="Concentric schematic showing the outer persica server shell surrounding the inner hexagonal carozo sans-IO core, with users, services, operators, and storage connecting only to the outer shell">
</picture>

## Why Persica Exists

Persica serves one trust domain and one root HTTPS issuer per process. Operators can manage clients and principals from a terminal or reconcile declarative configuration as part of a deployment.

The browser interface covers end-user authentication and consent. Administration uses an isolated REST and gRPC API, offline CLI commands, and declarative `persica reconcile`.

The `carozo` protocol core takes time, randomness, and storage as explicit inputs. The server connects it to network listeners, cryptographic providers, and PostgreSQL. Read [System Architecture](docs/architecture/architecture.md) for the design and scope boundaries.

## Core Capabilities

Persica focuses on five operational areas:

- **Browser sign-in.** Use authorization codes with mandatory PKCE, OpenID Connect, WebAuthn passkeys, TOTP multi-factor authentication, and built-in login and consent pages.
- **Service and workload identity.** Authenticate services with asymmetric keys, mutual TLS, or workload federation. Use proof-of-possession tokens and MCP agent authorization for delegated access.
- **Headless administration.** Register clients, manage principals, and configure trust policies through the administrative API or `persica reconcile`.
- **Transport and signing.** Persica serves HTTP/2 over TLS 1.3, supports automatic HTTPS and hybrid post-quantum key exchange, and publishes multiple signing keys during rotation. Each workspace crate forbids `unsafe` code.
- **Storage and operations.** Use in-memory storage for local evaluation or PostgreSQL 18 for durable state. Monitor the server through Prometheus metrics, structured JSON logs, and OpenTelemetry traces.

## Project Status and Scope

Review these project boundaries before deploying Persica:

- **Pre-1.0 and pre-audit:** Persica and Carozo have not yet undergone an independent third-party cryptographic or security audit. Review [Threat Model](docs/architecture/threat-model.md) before production deployment.
- **Deployment scope.** Each process serves one trust domain. Replicas use the same PostgreSQL primary for signing-key publication and client discovery. Distribute the active and staged private keys to every replica before [rotating signing keys](docs/how-to/rotate-signing-keys.md).
- **Reusable protocol library:** The zero-IO protocol core ([`carozo`](crates/carozo/README.md)) and cryptographic primitives ([`carozo-crypto`](crates/carozo-crypto/README.md)) live as separate pure-Rust crates for teams auditing or embedding the engine directly.

## Running Persica Locally

Start a local TLS 1.3 HTTP/2 server from the repository root with the committed development fixtures.

1. Enter the reproducible Nix shell, or verify that your host toolchain runs Rust `1.94.1` from [rust-toolchain.toml](rust-toolchain.toml):

```sh
nix develop
```

2. Start the server with the committed local configuration:

```sh
cargo run -p persica-server --locked -- serve --config config/example.toml
```

3. Query the OpenID Connect discovery document from a second terminal:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://127.0.0.1:8080/.well-known/openid-configuration
```

Step 3 confirms that the server accepts TLS 1.3 HTTP/2 connections and publishes OpenID Connect discovery metadata for `https://127.0.0.1:8080`. The files in [config/example.toml](config/example.toml) and `fixtures/tls/` are public development material for local testing only. Continue with [Local Server Quickstart](docs/tutorials/local-quickstart.md) and [Sample Browser Client](examples/browser-client/README.md) to complete an interactive login.

## Documentation and Governance

Start from the goal-oriented [Documentation Hub](docs/README.md), or open a section index directly:

| Section | Purpose | Directory index |
| --- | --- | --- |
| Tutorials | Guided local walkthroughs and runnable sample clients | [Tutorials Index](docs/tutorials/README.md) |
| How-to guides | Task-focused deployment, security, and day-2 runbooks | [How-To Guides Index](docs/how-to/README.md) |
| Reference | CLI flags, TOML schema, HTTP routes, benchmarks, and standards | [Reference Index](docs/reference/README.md) |
| Architecture | System design, domain model, port contracts, and threat model | [Architecture Index](docs/architecture/README.md) |

See the [Security Policy](SECURITY.md), [Contributing Guide](CONTRIBUTING.md), [Changelog](CHANGELOG.md), [Apache-2.0 License](LICENSE), and [third-party asset notices](docs/assets/NOTICE.txt).
