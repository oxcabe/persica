# Changelog

This file follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Persica uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-20

**Persica 0.1.0 is for evaluation only.** Review [client compatibility](docs/reference/conformance-profile.md) and the [security policy](SECURITY.md) before trying the server. Persica has no OpenID certification or independent audit. Some [load measurements](docs/reference/benchmarks.md) exceeded the latency targets.

### Added

- [Browser sign-in](docs/tutorials/first-sign-in.md) with authorization codes, PKCE, and OpenID Connect ID tokens. Users can approve access, sign in with a passkey, add a one-time password, and end a session.
- [Service access](docs/how-to/configure-services-par-and-dpop.md) with signed client assertions, proof-bound tokens, and certificate authentication. Web clients can [push authorization requests](docs/how-to/push-authorization-requests.md) before redirecting the browser. Clients can [refresh eligible grants and check token status](docs/how-to/revoke-and-introspect-tokens.md).
- [Workload federation](docs/how-to/federate-cloud-workloads.md) with trusted JWT issuers, SPIFFE identities, and delegated token exchange. The [MCP example](examples/mcp-agent-client/README.md) demonstrates tool permissions, stronger sign-in, and delegation across issuers.
- [Headless administration](docs/reference/admin-api.md) through REST, optional gRPC, CLI provisioning, and declarative reconciliation. Operators can query audit records, collect Prometheus metrics, and export traces.
- [PostgreSQL 18 storage](docs/how-to/deploy-with-postgresql.md) with explicit migrations, writable database checks, ordered audit writes, and coordinated signing and discovery across replicas. Deployment examples cover [Compose](deploy/compose/README.md) and [Kubernetes](docs/how-to/deploy-on-kubernetes.md).
- [TLS certificate management](docs/how-to/manage-keys-and-tls.md) with operator-provided files, an internal CA, or automatic ACME renewal.
- Rust libraries for [protocol decisions](crates/carozo/README.md) and [cryptographic operations](crates/carozo-crypto/README.md). The workspace includes [shared test suites](crates/persica-testkit/README.md) and [build verification commands](docs/how-to/verify-and-rollback.md).

### Security

- Inbound HTTP requires HTTP/2 over TLS 1.3. The TLS provider prefers hybrid key exchange. The server separates public, mutual TLS, and administrative traffic.
- The server signs tokens with ECDSA, Ed25519, or ML-DSA. It can verify external RSA signatures. It does not issue `RS256` ID tokens.
- [Signing key rotation](docs/how-to/rotate-signing-keys.md) publishes a replacement before promotion and retains the previous public key for verification.
- Single-use codes, rotating refresh tokens, sign-in limits, and bounded password checks protect interactive flows. The [threat model](docs/architecture/threat-model.md) explains the limits of these controls.

[Unreleased]: https://github.com/oxcabe/persica/compare/v0.1.0...main
[0.1.0]: https://github.com/oxcabe/persica/releases/tag/v0.1.0
