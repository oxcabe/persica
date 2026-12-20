# carozo Protocol Core

`carozo` implements the [Persica authorization-code profile](https://github.com/oxcabe/persica/blob/main/docs/reference/conformance-profile.md) for OAuth and OpenID Connect. Embed the deterministic protocol core in a Rust service or run the `persica` server for a complete identity provider.

## Architecture Guarantees

- Zero input or output (IO): no async runtime, HTTP stack, database driver, logger, ambient clock, or OS entropy source.
- The crate forbids `unsafe` code. The workspace checks its dependency graph against an explicit allowlist.
- Explicit time, randomness, and persistence ports passed by callers so every protocol decision is deterministic and independently auditable.
- Two closed result channels: `Outcome<T>` for protocol outcomes and `Fault` for invariant or capability failures, with security audit events returned as values inside `Decision<T>`.

## Protocol Capabilities

- OAuth authorization code flow with mandatory `S256` PKCE, exact redirect URI validation, and single-use refresh token rotation with replay revocation.
- OpenID Connect Core discovery, ID tokens, UserInfo, and RP-Initiated Logout.
- Pushed Authorization Requests (PAR), DPoP sender-constrained tokens, `private_key_jwt`, RFC 8705 mutual TLS certificate-bound tokens, and SPIFFE trust-domain validation.
- Passkeys (WebAuthn/FIDO2), TOTP, recovery codes, RFC 9470 step-up authentication, RFC 9396 Rich Authorization Requests (RAR), workload token exchange (RFC 8693), and MCP Client ID Metadata Documents (CIMD).

## Security Notice

This crate is pre-1.0 software and has not undergone an independent third-party cryptographic or security audit.

## Apache-2.0 License

Licensed under the [Apache License, Version 2.0](https://github.com/oxcabe/persica/blob/main/LICENSE).
