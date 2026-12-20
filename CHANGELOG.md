# Changelog

All notable changes to Persica and Carozo are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Pure sans-IO `carozo` protocol core implementing OAuth 2.1 authorization code flow with mandatory PKCE `S256`, case-sensitive scopes, and OpenID Connect sign-in over GET or form POST.
- Signed ID tokens, `/oauth2/userinfo`, RP-Initiated Logout, token revocation, token introspection, and single-use refresh token rotation with atomic replay revocation.
- Pushed Authorization Requests (PAR), DPoP sender-constrained tokens (`cnf.jkt`), `private_key_jwt`, and RFC 10070 client assertion authentication.
- WebAuthn resident passkeys with bounded linear CBOR and COSE decoding, RFC 6238 TOTP with recovery codes, and sign-in lockout protection. Passkey claims identify key possession and user presence without assuming hardware protection.
- Minimal server-rendered end-user login, multi-factor authentication, consent, and logout HTML views with strict Content Security Policy headers.
- Pure-Rust `ES256`, `ES384`, `Ed25519`, and FIPS 204 `ML-DSA` token signing in `carozo-crypto` with coordinated signing-key rotation and discovery across PostgreSQL replicas.
- Pure-Rust TLS 1.3 `CryptoProvider` in `persica-tls` with RFC 10024 hybrid post-quantum key exchange (`X25519MLKEM768` and `SecP384r1MLKEM1024`).
- Built-in pure-Rust ACME `TLS-ALPN-01` certificate provisioning and ARI renewal alongside `files` and `internal` TLS modes.
- Dedicated RFC 8705 mutual TLS listener with SPIFFE trust-domain isolation, certificate-bound tokens (`cnf.x5t#S256`), and live trust-bundle reload.
- Secretless workload federation with RFC 7523 `jwt-bearer`, delegation-only RFC 8693 `token-exchange`, RFC 8707 `resource` indicators, and per-client quotas.
- MCP and enterprise agent authorization with opt-in CIMD, RFC 9396 `authorization_details`, RFC 9470 step-up authentication, and two-leg ID-JAG federation.
- Isolated headless administrative REST and optional unary gRPC endpoints, offline CLI provisioning, and declarative `persica reconcile` with opt-in pruning for explicitly managed collections.
- PostgreSQL 18 persistence with atomic migrations, ordered audit appends, writable database checks, Prometheus metrics, and zero-SDK OpenTelemetry OTLP trace export.
- Shared `persica-testkit` async conformance suites, regression cases, randomized property tests, pure-Rust `cargo xtask` gates, Compose and Kubernetes deployments, a local HTTP/2 health probe, and Nix packaging.

### Security

- Enforced `#![forbid(unsafe_code)]`, zero C or assembly dependencies, and bounded linear byte scanners with zero `regex` dependencies in default builds.
- Enforced constant-time authentication parity across missing and invalid credentials, secret zeroization on drop, and a bounded Argon2id verification pool.
- Enforced a startup loopback guard on cleartext PostgreSQL TCP connections, strict mode-`0600` secret file checks, and explicit CORS allowlists.
- Isolated mutual TLS and administrative listeners from public browser traffic, and pinned outbound JWKS and CIMD fetches against SSRF.

[Unreleased]: https://github.com/oxcabe/persica
