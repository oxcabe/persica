# Workspace Dependency Budget and Policy Reference

This reference specifies the pinned Rust toolchain, workspace crate publishability policy, direct dependency budget, optional feature crates, development dependencies, transport security provider policy, rejected dependency candidates, core allowlist gate, and release audit rules for Persica. Contributors and reviewers use this document to evaluate every supply-chain change against the pure-Rust constraint and the core purity boundary. Adding a direct crate requires a verified version, a minimum supported Rust version check, and an entry in this document.

## Toolchain and Minimum Supported Rust Version

The workspace uses Rust Edition 2024 with a minimum supported Rust version (MSRV) floor of `1.94`, set by `sqlx 0.9.1`, which requires Rust `1.94.0`. The pinned development compiler in [rust-toolchain.toml](../../rust-toolchain.toml) is `1.94.1` with the `minimal` profile and the `rustfmt` and `clippy` components.

The Nix flake in [flake.nix](../../flake.nix) pins `nixpkgs`, `oxalica/rust-overlay`, `ipetkov/crane`, and `jdx/mr-boxington`. It reads [rust-toolchain.toml](../../rust-toolchain.toml) for `aarch64-darwin`, `x86_64-linux`, and `aarch64-linux`. [Cargo.lock](../../Cargo.lock) records the resolved crate versions.

## Workspace Crate Publishability Policy

The Cargo workspace divides its six crates into two publishable libraries and four unpublished internal crates, enforced by Check 7 of `cargo xtask gate-deps` and verified offline by `cargo xtask package`:

- **Publishable crates.io libraries (`carozo` and `carozo-crypto`):** Declare complete crates.io package metadata (`description`, `readme`, `license = "Apache-2.0"`, `repository`, `homepage`, `keywords`, and `categories`), omit `publish = false`, and pin versioned inter-crate dependencies (`carozo` depends on `carozo-crypto` with both `path` and `version`).
- **Unpublished workspace crates (`persica-tls`, `persica-server`, `persica-testkit`, and `xtask`):** Set `publish = false` so application binaries, internal TLS adapters, verification suites, and automation runners stay out of the public crate registry while sharing the same pinned lockfile.

## Default Dependency Budget

This table records the approved release dependency budget across the workspace crates. A row marked `Active` is declared in a workspace crate manifest today. A row marked `Budget` is pre-approved for planned capabilities and is not yet declared in a package `[dependencies]` table, even if it already appears transitively in `Cargo.lock`.

| Crate | Version | Status | Owner | Purpose and configuration |
| --- | --- | --- | --- | --- |
| `serde` | `1.0.230` | Active | `carozo`, `persica-server`, `xtask` | Serialization derives for wire and administrative JSON types. The workspace enables `derive`. MSRV `1.71`. |
| `serde_json` | `1.0.157` | Active | `carozo`, `persica-server`, `persica-testkit`, `xtask` | JOSE payload, JWK, audit record, and administrative JSON encoding and parsing (`default-features = false`, `std`). The `preserve_order` feature is forbidden so JSON key order never affects decisions. |
| `base64` | `0.23.1` | Active | `carozo`, `carozo-crypto`, `persica-server`, `persica-testkit`, `xtask` | Unpadded base64url encoding and strict decoding for JOSE segments, PKCE challenges, JWK coordinates, identifiers, ACME JWS payloads, and offline key provisioning. |
| `jiff` | `1.0.1` | Active | `carozo` | Timestamp arithmetic and RFC 3339 parsing (`default-features = false`, `std`, omitting the bundled IANA time zone database). Cross-target evaluation records three target-gated `jiff` helper crates (`jiff-static`, `portable-atomic`, and `portable-atomic-util`) in [crates/xtask/core-deps.allow](../../crates/xtask/core-deps.allow) per [ADR 0001](../adr/0001-enforce-pure-protocol-core-and-dependency-budget.md). |
| `thiserror` | `2.0.21` | Active | `carozo`, `carozo-crypto` | `Display` and `Error` derives for `Fault` and pure domain errors. Shares `syn` and `quote` with `serde`. |
| `zeroize` | `1.9.2` | Active | `carozo`, `carozo-crypto`, `persica-tls`, `persica-server` | Erases `Secret`, private-key, and ephemeral key-exchange buffers on drop. |
| `subtle` | `2.6.1` | Active | `carozo`, `carozo-crypto`, `persica-server` | Constant-time equality for PKCE challenge verification, key consistency checks, and secret or MAC comparisons. |
| `sha1` | `0.11.0` | Active | `carozo-crypto` | Pure-Rust SHA-1 (`default-features = false`) exclusively for RFC 6238 HMAC-SHA1 TOTP verification; never used for signatures or password and token hashing. |
| `sha2` | `0.11.1` | Active | `carozo-crypto`, `persica-tls`, `persica-server`, `persica-testkit` | SHA-256, SHA-384, and SHA-512 digests for JWK thumbprints, PKCE `S256` challenges, `at_hash` claims (`ES256`, `ES384`, and `Ed25519`), HMAC-SHA256 TOTP, TLS 1.3 transcripts and WebPKI verification, hashes at rest, and `Hkdf::<Sha256>` subkey derivation for PostgreSQL ACME private key encryption. |
| `shake` | `0.1.0` | Active | `carozo-crypto` | Pure-Rust SHAKE256 extendable-output digest (`default-features = false`, MSRV `1.85`, `MIT OR Apache-2.0`) for OpenID Connect `at_hash` derivation on RFC 9964 `ML-DSA` ID tokens and internal `ML-DSA` hashing. |
| `hmac` | `0.13.0` | Active | `carozo-crypto`, `persica-tls` | Pure-Rust HMAC-SHA1, HMAC-SHA256, and HMAC-SHA384 for RFC 6238 TOTP verification, stateless `DPoP-Nonce` authentication (`carozo_crypto::hmac_sha256`), and TLS 1.3 HKDF (`zeroize` enabled). |
| `aes-gcm` | `0.11.1` | Active | `persica-tls`, `persica-server` | Pure-Rust `AES-128-GCM` and `AES-256-GCM` authenticated encryption (`default-features = false`, features `aes`, `alloc`, `zeroize`) for TLS 1.3 record protection and application-layer encryption of PostgreSQL ACME private keys at rest. |
| `chacha20poly1305` | `0.11.0` | Active | `persica-tls` | Pure-Rust `ChaCha20-Poly1305` authenticated encryption (`default-features = false`, features `alloc`, `zeroize`, MSRV `1.85`, `Apache-2.0 OR MIT`) for the TLS 1.3 `TLS13_CHACHA20_POLY1305_SHA256` cipher suite. |
| `hkdf` | `0.13.0` | Active | `persica-server` | Pure-Rust `HKDF-SHA256` key derivation (`default-features = false`) deriving table-scoped subkeys for PostgreSQL ACME private key encryption from `tls.storage_key_file`. |
| `p256` | `0.14.0` | Active | `carozo-crypto`, `persica-tls`, `persica-server`, `persica-testkit` | Pure-Rust `ES256` signing and verification (`default-features = false`, features `ecdsa`, `pem`, `alloc`), TLS 1.3 `secp256r1` ECDHE (`ecdh` in `persica-tls`), embedded internal PKI leaf and CA signing, and ACME account and leaf keys. |
| `p384` | `0.14.0` | Active | `carozo-crypto`, `persica-tls`, `persica-server`, `persica-testkit` | Pure-Rust `ES384` signing and verification (`default-features = false`, features `ecdsa`, `pem`, `alloc`), TLS 1.3 `secp384r1` and `SecP384r1MLKEM1024` ECDHE key exchange (`ecdh` in `persica-tls`), and `P-384` certificate minting (MSRV `1.85`, `Apache-2.0 OR MIT`). |
| `ed25519-dalek` | `3.0.0` | Active | `carozo-crypto`, `persica-tls`, `persica-testkit` | Ed25519 signing and strict verification (`default-features = false`, features `fast`, `zeroize`, `pem`, `pkcs8`) for JOSE tokens and TLS 1.3 handshakes, resolving `curve25519-dalek 5.1.0` with zero entropy or C crates. |
| `rsa` | `0.10.0` | Active | `carozo-crypto`, `persica-tls`, `persica-testkit` | Pure-Rust verify-only RSA (`default-features = false`, features `encoding`, `pkcs1v15`, MSRV `1.87`, `MIT OR Apache-2.0`) for outbound WebPKI certificate chain and TLS 1.3 verification in `persica-tls`, and isolated verify-only external `RS256` and `PS256` verification in `carozo-crypto` (`2048`-bit to `4096`-bit modulus, odd `e >= 65537`, zero signing or entropy exposure per [ADR 0007](../adr/0007-enforce-witness-typed-jwt-verification-refresh-rotation-and-isolated-external-rsa.md)). Adds `crypto-primes`, `pkcs1`, and `rsa` to [crates/xtask/core-deps.allow](../../crates/xtask/core-deps.allow). |
| `ml-dsa` | `0.1.2` | Active | `carozo-crypto` | Pure-Rust FIPS 204 and RFC 9964 `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` pure deterministic and caller-supplied hedged signing, lazy verification, and PKCS#8 encoding (`default-features = false`, features `alloc`, `pkcs8`, `zeroize`, MSRV `1.87`, `Apache-2.0 OR MIT`), reaching zero entropy crates. |
| `ml-kem` | `0.3.4` | Active | `persica-tls` | Pure-Rust FIPS 203 `ML-KEM-768` and `ML-KEM-1024` encapsulation and decapsulation (`default-features = false`, features `alloc`, `zeroize`, `hazmat`, MSRV `1.87`, `Apache-2.0 OR MIT`) for RFC 10024 hybrid TLS 1.3 key exchange (`X25519MLKEM768` and `SecP384r1MLKEM1024`). |
| `x25519-dalek` | `3.0.0` | Active | `persica-tls` | Pure-Rust X25519 Diffie-Hellman component (`default-features = false`, features `static_secrets`, `zeroize`, MSRV `1.85`, `BSD-3-Clause`) for classical `X25519` and RFC 10024 `X25519MLKEM768` hybrid TLS 1.3 key exchange. |
| `argon2` | `0.6.0` | Active | `carozo-crypto` | Argon2id principal credential verification (`default-features = false`, features `alloc`, `password-hash`, `zeroize`) within closed core parameter bounds. |
| `getrandom` | `0.4.3` | Active | `persica-tls`, `persica-server`, `persica-testkit`, `carozo-crypto` (dev) | Sole operating system entropy source (`SystemRandomSource`, TLS 1.3 provider randomness, and test fixtures). Never enters `carozo` or non-dev `carozo-crypto`. |
| `tokio` | `1.54.1` | Active | `persica-server`, `persica-testkit`, `xtask` | Async runtime (`rt-multi-thread`, `net`, `signal`, `time`, `sync`, `macros`; `io-util` in test and dev only). Excludes `fs` and `process`. |
| `hyper` | `1.12.0` | Active | `persica-server` | HTTP/2-only inbound servers (including unary gRPC trailers and the `[mtls]` listener), outbound HTTP/2 clients for ACME, `reconcile`, and OTLP trace export, and opt-in outbound-only HTTP/1.1 fallback inside `outbound_http` (`default-features = false`, features `server`, `client`, `http2`, `http1`). Enabling `http1` adds pure-Rust `httparse 1.10.1` (`MIT OR Apache-2.0`, zero non-dev dependencies, verified against Rust `1.94.1`). |
| `hyper-util` | `0.1.21` | Active | `persica-server` | Tokio runtime adapters for `hyper` (`tokio`, `server`; no client feature). |
| `rustls` | `0.23.46` | Active | `persica-tls`, `persica-server`, `persica-testkit` | Pure-Rust TLS 1.3 engine with ALPN (`default-features = false`, `std`). Its `rustls-pki-types` PEM decoder removes any need for a separate PEM crate. |
| `tokio-rustls` | `0.26.6` | Active | `persica-server`, `persica-testkit` | Async TLS handshakes and `LazyConfigAcceptor` dispatch on Tokio (`default-features = false`, `logging`). |
| `webpki-roots` | `1.0.12` | Active | `persica-server` | Pure-Rust Mozilla WebPKI root certificates (`CDLA-Permissive-2.0`, zero C or FFI) used for outbound external JWKS, ACME, `reconcile`, and OTLP HTTPS verification when an explicit CA bundle is omitted. |
| `x509-cert` | `0.3.1` | Active | `persica-server`, `persica-testkit`, `persica-tls` (dev) | Pure-Rust X.509 certificate, PKCS#10 CSR, RFC 8705 client certificate SAN, EKU, and BasicConstraints, and RFC 8737 `id-pe-acmeIdentifier` builder and parser (`builder`, `pem`, `std`) for `[mtls]`, `tls.mode = "internal"`, `tls.mode = "acme"`, and development fixtures. |
| `h2` | `0.4.20` | Active | `persica-server` (dev), `persica-testkit` | HTTP/2 framing engine behind `hyper` and test HTTP/2 client for evidence checks. |
| `http` | `1.5.0` | Active | `persica-server`, `persica-testkit`, `xtask` | HTTP method, status, and header types exposed by `hyper`. |
| `http-body-util` | `0.1.5` | Active | `persica-server` | Bounded request body collection enforcing the 65,536-byte limit. |
| `bytes` | `1.12.2` | Active | `persica-server`, `persica-testkit` | Reference-counted byte buffers for zero-copy cached discovery and JWKS responses. |
| `sqlx` | `0.9.1` | Active | `persica-server` | PostgreSQL pool and embedded migration runner (`default-features = false`, features `runtime-tokio`, `postgres`, `migrate`, `tls-none`). No compile-time SQL macros. |
| `tracing` | `0.1.44` | Active | `persica-server` | Structured diagnostics and audit trail emission. |
| `tracing-subscriber` | `0.3.23` | Active | `persica-server` | JSON diagnostic formatting (`fmt`, `json`). Excludes `env-filter` because it pulls `regex`. |
| `toml` | `1.2.2` | Active | `persica-server` | Parses configuration files into a table walked manually by `persica-server`. |

## Optional Feature Crates

The following optional feature crates are deferred budget entries and are not enabled in the default build. Several primitives already appear directly in `persica-tls` or `persica-server`; each row names the direct crates that the planned protocol feature exposes.

| Feature name | Crates and versions | Status | Planned purpose |
| --- | --- | --- | --- |
| `legacy-rsa` | `rsa` `0.10.0` | Deferred protocol feature (verify-only active in `carozo-crypto` and `persica-tls`) | Opt-in first-party RS256 and PS256 JOSE signing interoperability with legacy relying parties and external OIDF submissions |
| `jwe` | `aes-gcm` `0.11.1`, `hkdf` `0.13.0` | Deferred protocol feature (primitives active in `persica-tls` and `persica-server`) | JSON Web Encryption token support (`aes-gcm` and `hkdf` are active in `persica-tls` and `persica-server`) |

## Development Dependency Set

The workspace uses `proptest` in tests. The unpublished `persica-testkit` crate depends directly on `openidconnect`, so `xtask` also builds that client. The release dependency checks cover the server, its TLS provider, and both publishable libraries.

| Crate | Version | Purpose and configuration |
| --- | --- | --- |
| `proptest` | `1.12.0` | Property-based tests for parsers, domain types, and protocol state machines. |
| `openidconnect` | `4.1.0` | Independent OpenID Connect client (`default-features = false`, no HTTP client) that validates discovery metadata, `/oauth2/jwks`, and issued ID tokens in `persica-testkit` (`suites::interop` and `suites::conformance`) via `cargo xtask gate`. |

Upgrading or isolating external differential client tooling outside the primary workspace lockfile to retire duplicate-version skips and development advisories in [deny.toml](../../deny.toml) remains deferred (see [Technical Risks and Open Questions](../architecture/architecture.md#technical-risks-and-open-questions)).

## Transport Security Provider Policy

The server terminates TLS 1.3 with ALPN `h2` using `rustls` `0.23.46` and the internal workspace crate `persica-tls`, keeping the default build free of C, assembly, and pre-release third-party providers. The following operational rules govern this provider choice:

1. The internal `persica-tls` crate implements a focused, TLS 1.3-only `rustls::crypto::CryptoProvider` over audited RustCrypto and dalek crates with zero TLS 1.2 suites, zero QUIC code, zero `paste`, and zero `unsafe` code.
2. Every signing key loaded by `persica-tls` (`P-256`, `P-384`, and `Ed25519`) implements `SigningKey::public_key()` natively so `CertifiedKey::keys_match()` refuses any mismatched certificate and key pair at startup and reload.
3. Clients that cannot negotiate `h2` never reach an HTTP handler: an ALPN mismatch fails inside `rustls`, and a peer offering no ALPN closes before sending a frame.

Neither `carozo` nor `carozo-crypto` depends on TLS crates. If a future deployment requires FIPS 140-3 validated cryptography, replacing the provider with `aws-lc-rs` (which compiles C) remains isolated to one transport module in `persica-server`.

## Rejected Dependency Candidates

Reviewers must not re-open the following rejected crates without new architectural evidence:

| Rejected candidate | Reason for rejection |
| --- | --- |
| `axum`, `actix-web` | The fixed public route table is small; a hand-written router removes `tower`, `matchit`, and their transitive graph. |
| `ring`, `aws-lc-rs` (default build) | Both compile C and assembly, violating the pure-Rust default build constraint. |
| `chrono` | `jiff` supersedes it with a smaller, cleaner API. |
| `uuid` | 128-bit random identifiers from `getrandom` encoded as base64url remove a crate and features. |
| `regex` | Catastrophic backtracking on attacker-controlled input is a denial-of-service class; every parser is a bounded linear byte scanner. |
| `anyhow` | Type-erased errors undermine the two-channel `Outcome` and `Fault` taxonomy; startup uses `Box<dyn Error + Send + Sync>`. |
| `jsonwebtoken`, `josekit` | `carozo` owns its JOSE serialization and verification boundary. |
| `openssl` | C codebase with a large attack surface and memory-safety history. |
| `moka` | Version 1 uses immutable `Arc` snapshots for key sets and bounded maps for runtime adapters. |
| `metrics`, `prometheus` | A small Prometheus text-format writer removes an entire dependency tree. |
| `rand` | `getrandom` supplies the sole entropy capability required by the server. |
| `sqlx` with `sqlite` | Bundled SQLite compiles C. |
| `rcgen` | Pulls `ring` or `aws-lc-rs` C backends regardless of feature selection; internal PKI, ACME certificates, and development fixtures use `x509-cert`, `p256`, and `p384`. |
| `instant-acme`, `rustls-acme`, `yacme` | Pull `ring` or `aws-lc-rs` C backends, depend on rejected `rcgen`, or introduce duplicate dependency majors and omit RFC 8737 `TLS-ALPN-01` ([ADR 0005](../adr/0005-support-closed-tls-modes-live-reload-and-pure-rust-acme.md)). |
| `rustls-rustcrypto` | Remained pre-release (`0.1.0-pre.0`), pulled unmaintained `paste` (`RUSTSEC-2024-0436`), omitted `SigningKey::public_key()`, and lacked RFC 10024 hybrid key exchange; replaced by internal `persica-tls` ([ADR 0004](../adr/0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md)). |
| `ps-rustcrypto`, `oxitls-adapter-rustls-rustcrypto` | Limited review history and duplicate RustCrypto major versions compared to the internal `persica-tls` provider ([ADR 0004](../adr/0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md)). |
| `embedded-tls` | Client-only implementation that cannot terminate a server listener. |
| `tonic`, `prost`, `prost-build` | Pull `regex` on the build edge (failing `cargo xtask gate-deps` Check 5), introduce a duplicate `base64` version (failing `deny.toml`), and pull already-rejected `axum`, `tower`, and `anyhow`; `persica-server` uses a zero-dependency bounded linear Proto3 codec over `hyper` HTTP/2 trailers ([ADR 0013](../adr/0013-provide-headless-admin-surface-bounded-proto3-grpc-and-reconciler.md)). |
| `opentelemetry`, `opentelemetry_sdk`, `opentelemetry-otlp` | Pull rejected `tonic`, `prost`, `regex`, and duplicate dependency majors; `persica-server::telemetry` exports bounded OTLP/gRPC and OTLP/HTTP traces directly over `proto_wire` and `hyper` HTTP/2 ([ADR 0014](../adr/0014-export-bounded-zero-sdk-telemetry-and-run-offline-verification-gates.md)). |
| `quick-protobuf` | Pulls `regex` and `anyhow` on its code generation path; `persica-server` uses a zero-dependency bounded linear Proto3 codec ([ADR 0013](../adr/0013-provide-headless-admin-surface-bounded-proto3-grpc-and-reconciler.md)). |
| `protobuf` | Links the C++ `upb` runtime through FFI, violating the zero-C default build constraint ([ADR 0013](../adr/0013-provide-headless-admin-surface-bounded-proto3-grpc-and-reconciler.md)). |

## Core Dependency Allowlist Gate

The [dependency gate](../../crates/xtask/src/gate_deps.rs) runs these checks in both `cargo xtask gate` and `cargo xtask release`.

1. **Cross-target exact allowlist match:** Computes `cargo tree -p carozo --edges normal,build --prefix none --locked --target all --format '{p}'` and requires exact equality with [crates/xtask/core-deps.allow](../../crates/xtask/core-deps.allow). Per [ADR 0001](../adr/0001-enforce-pure-protocol-core-and-dependency-budget.md), evaluating across `--target all` produces identical results on macOS and Linux and explicitly accounts for `libc` (reached by `cpufeatures` on `aarch64-darwin`) and the target-gated `jiff` helper crates (`jiff-static`, `portable-atomic`, and `portable-atomic-util`).
2. **Feature-expanded entropy ban:** Computes `cargo tree --all-features --edges normal,build,features --target all` for both `carozo` and `carozo-crypto` and rejects `getrandom` and `rand`. (`rand_core` is permitted because it is an interface crate with no entropy source.)
3. **Pure source IO scan:** Scans every `.rs` file in `crates/carozo/src` and `crates/carozo-crypto/src` for ambient standard library modules (`std::fs`, `std::net`, `std::process`, `std::env`, `std::io`, `std::time::SystemTime`, `std::time::Instant`, `std::os`, including grouped `use std::{...}` imports). The scan also rejects runtime, driver, and entropy crate names.
4. **Technology-free port scan:** Scans every `crates/carozo/src` file declaring a `pub trait` and forbids runtime, HTTP, database, crypto library, and standard IO names.
5. **Server zero-C, zero-assembly, and zero-regex check:** Computes `cargo tree -p persica-server --edges normal,build --prefix none --locked --target all --format '{p}'`. It rejects C or assembly build tools and bindings (`cc`, `cmake`, `bindgen`, `pkg-config`, `nasm-rs`, `autotools`, `meson`, `vcpkg`, `ring`, `aws-lc-sys`, `aws-lc-rs`, `openssl`, `openssl-sys`, `libsqlite3-sys`, `libpq-sys`, `libz-sys`, `zstd-sys`, `bzip2-sys`, `curl-sys`, `boring-sys`, and `libsodium-sys`). It also rejects regular-expression crates (`regex`, `regex-automata`, `regex-syntax`, `regex-lite`, and `fancy-regex`).
6. **Inbound HTTP/2-only and outbound HTTP/1.1 isolation scan:** Scans every `.rs` file in `crates/persica-server/src` with a linear Rust 2024 lexer to forbid `hyper::server::conn::http1`, `server::conn::http1`, and `hyper_util::server::conn::auto` across all server sources. Confines `client::conn::http1` strictly to `crates/persica-server/src/outbound_http.rs` and confines `b"http/1.1"` strictly to `crates/persica-server/src/http2_transport.rs` and `crates/persica-server/src/outbound_http.rs`.
7. **Workspace publishability verification:** Confirms that `carozo` and `carozo-crypto` include complete registry metadata and that the four internal crates set `publish = false`.
8. **Advisory exceptions:** Checks normal and build dependencies across all features and targets for each workspace crate except `persica-testkit` and `xtask`. Release dependency graphs must exclude all versions of `chrono` and versions of `rsa` below `0.10.0`.

## Release Dependency Policy

The [deny.toml](../../deny.toml) manifest configures `cargo deny --locked check`, invoked alongside `cargo audit` by `cargo xtask release` (and `nix run .#check-release`) before releases:

- **Graph coverage (`[graph]`):** Evaluates `all-features = true` so optional dependencies are audited before release.
- **Advisories (`[advisories]`):** Denies yanked crates (`yanked = "deny"`) and ignores the following documented RustSec findings that also appear in `cargo xtask release`:
  - [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) covers `rsa 0.9.10`. The `openidconnect` verification client uses public keys to verify signatures.
  - [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) covers `chrono`, which `openidconnect` and `oauth2` use. The server and protocol core use `jiff`.
- **Licenses (`[licenses]`):** Enforces `confidence-threshold = 0.8` and `unused-allowed-license = "deny"` over verified SPDX identifiers (`MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-1-Clause`, `BSD-3-Clause`, `CDLA-Permissive-2.0`, `ISC`, `Unicode-3.0`, `Unlicense`, `LGPL-2.1-or-later`, and `Zlib`, covering `webpki-roots 1.0.12`, `foldhash 0.2.0`, and all `Apache-2.0` workspace crates).
- **Bans (`[bans]`):** Denies wildcard versions (`wildcards = "deny"`) and duplicate crate versions across normal and development graphs (`multiple-versions = "deny"`, `multiple-versions-include-dev = true`). The policy permits internal unpublished path dependencies (`allow-wildcard-paths = true`) and records a fixed `skip` list of existing transitive duplicates in [deny.toml](../../deny.toml).
- **Sources (`[sources]`):** Denies unknown registries and git sources (`unknown-registry = "deny"`, `unknown-git = "deny"`), permitting only `https://github.com/rust-lang/crates.io-index`.
