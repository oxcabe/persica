# carozo Protocol Core

`carozo` is the pure-Rust, sans-IO OAuth 2.1 and OpenID Connect protocol core for [Persica](https://github.com/oxcabe/persica). Use this crate directly to embed or audit deterministic OAuth 2.1 and OpenID Connect state machines in your own Rust service; deploy the `persica` server binary for a ready-to-run identity provider.

## Architecture Guarantees

- Zero input or output (IO): no async runtime, HTTP stack, database driver, logger, ambient clock, or OS entropy source.
- Zero `unsafe` code (`#![forbid(unsafe_code)]`), zero C dependencies, zero assembly, and zero regular expressions.
- Explicit time, randomness, and persistence ports passed by callers so every protocol decision is deterministic and independently auditable.
- Two closed result channels: `Outcome<T>` for protocol outcomes and `Fault` for invariant or capability failures, with security audit events returned as values inside `Decision<T>`.

## Protocol Capabilities

- OAuth 2.1 authorization code flow with mandatory `S256` PKCE, exact redirect URI validation, and single-use refresh token rotation with replay revocation.
- OpenID Connect Core discovery, ID tokens, UserInfo, and RP-Initiated Logout.
- Pushed Authorization Requests (PAR), DPoP sender-constrained tokens, `private_key_jwt`, RFC 8705 mutual TLS certificate-bound tokens, and SPIFFE trust-domain validation.
- Passkeys (WebAuthn/FIDO2), TOTP, recovery codes, RFC 9470 step-up authentication, RFC 9396 Rich Authorization Requests (RAR), workload token exchange (RFC 8693), and MCP Client ID Metadata Documents (CIMD).

## Security Notice

This crate is pre-1.0 software and has not undergone an independent third-party cryptographic or security audit.

## Apache-2.0 License

Licensed under the [Apache License, Version 2.0](https://github.com/oxcabe/persica/blob/main/LICENSE).
