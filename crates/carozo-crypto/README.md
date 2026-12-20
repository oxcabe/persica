# carozo-crypto Cryptographic Primitives

`carozo-crypto` provides the pure-Rust cryptographic primitives used by [`carozo`](https://github.com/oxcabe/persica) for JOSE, OAuth 2.1, and OpenID Connect. Use this crate directly for pure-Rust JOSE signing, Argon2id, and TOTP primitives with caller-supplied entropy; use `carozo` or deploy `persica` for complete OAuth 2.1 and OpenID Connect flows.

## Architecture Guarantees

- Zero `unsafe` code (`#![forbid(unsafe_code)]`), zero C dependencies, and zero assembly in the default build.
- Zero ambient IO, clock, or OS entropy access: signing and hashing operations accept explicit keys, salts, and randomness from callers.
- Automatic secret zeroization on drop (`zeroize`) and constant-time equality checks (`subtle`).

## Supported Algorithms

- **Signing and verification:** `ES256` (P-256), `ES384` (P-384), `Ed25519`, and post-quantum `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` (RFC 9964).
- **External verification only:** `RS256` and `PS256` (RSA-2048+ PKCS#1 v1.5 and PSS) for federated identity provider key sets.
- **Credentials and one-time factors:** Argon2id password hashing and verification, HMAC-SHA1/SHA-256 TOTP (RFC 6238), and domain-separated SHA-256 digests.

## Security Notice

This crate is pre-1.0 software and has not undergone an independent third-party cryptographic or security audit.

## Apache-2.0 License

Licensed under the [Apache License, Version 2.0](https://github.com/oxcabe/persica/blob/main/LICENSE).
