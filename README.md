# Persica Identity Provider

[![License](https://img.shields.io/badge/license-Apache--2.0-5B5751?style=flat)](LICENSE)
[![Rust MSRV](https://img.shields.io/badge/rust-1.94%2B-5B5751?style=flat)](Cargo.toml)
[![Unsafe Code](https://img.shields.io/badge/unsafe-forbid-5B5751?style=flat)](Cargo.toml)

Persica is a self-hosted, headless OAuth 2.1 and OpenID Connect identity provider. It issues and verifies tokens for browser users, backend services, and automated workloads from a single deployable binary, with strong defaults and a small codebase you can audit.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/overview-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/overview-light.svg">
  <img src="docs/assets/overview-light.svg" alt="Concentric schematic showing the outer persica server shell surrounding the inner hexagonal carozo sans-IO core, with users, services, operators, and storage connecting only to the outer shell">
</picture>

## Why Persica Exists

General-purpose identity suites bundle web admin portals, legacy federation protocols, and multi-tenant state into large deployments that are hard to automate and audit. Writing OAuth 2.1 and OpenID Connect handlers by hand goes the other way and invites subtle cryptographic and protocol bugs.

Persica takes a narrower path. One process serves one trust domain and one root HTTPS issuer, managed strictly through an isolated REST and gRPC API, offline CLI commands, and declarative `persica reconcile`.

All protocol logic lives inside `carozo`, a pure-Rust library with zero IO, zero ambient clocks, and zero ambient entropy. Network listeners, cryptography providers, and PostgreSQL storage live in `persica-server`, keeping the security boundary explicit and testable. Read [System Architecture](docs/architecture/architecture.md) for the full design and deliberate scope boundaries.

## Core Capabilities

Persica focuses on five operational areas:

- **Modern browser sign-in:** OAuth 2.1 with mandatory PKCE, OpenID Connect, WebAuthn passkeys, TOTP multi-factor authentication, and minimal built-in login and consent pages.
- **Service and workload identity:** Asymmetric service authentication, proof-of-possession tokens, mutual TLS with SPIFFE trust-domain isolation, workload federation, and MCP agent authorization.
- **Headless administration:** Manage clients, principals, and trust policies through an isolated REST and unary gRPC API, offline CLI commands, and declarative `persica reconcile`, with no admin web dashboard.
- **Modern transport and cryptography:** TLS 1.3 over HTTP/2 with built-in automatic HTTPS, zero-downtime key rotation, and hybrid post-quantum protection in pure Rust with zero `unsafe` code, C, or assembly.
- **Stateless operations:** Run in memory for local evaluation or scale stateless replicas over PostgreSQL 18 with Prometheus metrics, structured JSON logs, and OpenTelemetry trace export.

## Project Status and Scope

Review these project boundaries before deploying Persica:

- **Pre-1.0 and pre-audit:** Persica and Carozo have not yet undergone an independent third-party cryptographic or security audit. Review [Threat Model](docs/architecture/threat-model.md) before production deployment.
- **Single trust domain per process:** Persica deliberately excludes multi-tenant realms, SAML 2.0, LDAP or SCIM directories, embedded scripting, and SQLite. Read [Deliberate Scope Boundaries](docs/architecture/architecture.md#deliberate-scope-boundaries) for the complete list.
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

Governance and release documents live at the repository root: [Security Policy](SECURITY.md), [Contributing Guide](CONTRIBUTING.md), [Changelog](CHANGELOG.md), and [Apache-2.0 License](LICENSE).
