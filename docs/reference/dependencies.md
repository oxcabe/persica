# Workspace Dependencies and Rust Versions

Review a dependency change against the [direct dependencies](#default-dependency-budget), [excluded crates](#rejected-dependency-candidates), and [dependency gate](#core-dependency-allowlist-gate). A package in [Cargo.lock](../../Cargo.lock) can belong to a test tool or another target. Its presence alone does not authorize direct use.

Find a package by the component that uses it.

- [Protocol core](#protocol-core) and [cryptographic primitives](#cryptographic-primitives)
- [TLS provider](#tls-provider) and [server adapters](#server-adapters)
- [Development and verification](#development-dependency-set)

## Toolchain and Minimum Supported Rust Version

The [workspace manifest](../../Cargo.toml) sets Rust Edition 2024 and a minimum supported Rust version (MSRV) of `1.94`. The PostgreSQL driver `sqlx` requires `1.94.0`. The [toolchain file](../../rust-toolchain.toml) pins `1.94.1` with `rustfmt` and `clippy`. Use the [Nix development shell](../../CONTRIBUTING.md#development-environment). Changing the Rust version floor requires an [architecture decision](../adr/README.md#when-a-record-is-required).

The tables give the **resolved version** and the **upstream MSRV** of each direct dependency. Check both when you add or update a crate. `cargo metadata --locked --format-version 1` reports `version`, `rust_version`, and `manifest_path` for each package. Use the resolved package ID to distinguish releases that share a name.

## Workspace Crate Publishability Policy

All six packages inherit version `0.1.0` and MSRV `1.94`. Four also serve as direct path dependencies.

| Path dependency | Direct consumers |
| --- | --- |
| [`carozo`](../../crates/carozo/Cargo.toml) | `persica-server`, `persica-testkit`, `xtask` |
| [`carozo-crypto`](../../crates/carozo-crypto/Cargo.toml) | `carozo`, `persica-server`, `persica-testkit`, `xtask` |
| [`persica-tls`](../../crates/persica-tls/Cargo.toml) | `persica-server`, `persica-testkit` |
| [`persica-testkit`](../../crates/persica-testkit/Cargo.toml) | `xtask` and the tests in `persica-server` |

Only `carozo` and `carozo-crypto` can publish to crates.io. They provide a description, README, Apache-2.0 license, repository, homepage, keywords, and categories. For these libraries, normal and build dependencies that use a path must also specify a version. The `carozo` dependency on `carozo-crypto` shows both fields.

The [server](../../crates/persica-server/Cargo.toml), TLS provider, test kit, and [`xtask`](../../crates/xtask/Cargo.toml) set `publish = false`. Check 7 of `cargo xtask gate-deps` enforces the publication boundary. `cargo xtask package` packages both libraries offline.

## Default Dependency Budget

Each registry package in this section appears under the first component that declares it as a normal dependency. The [workspace manifest](../../Cargo.toml) sets common features. Member manifests record additional features and the [verification dependencies](#development-dependency-set).

To see all consumers of a particular version, use an inverse dependency tree. For example, the two `rsa` versions reach different workspace packages.

```sh
cargo tree --locked --workspace --target all -i rsa@0.10.0
cargo tree --locked --workspace --target all -i rsa@0.9.10
```

### Protocol Core

[`carozo`](../../crates/carozo/Cargo.toml) owns the protocol and wire types. Keep `serde_json` on `std` without `preserve_order`. The core takes time as an input and uses `jiff` without the bundled time zone database.

| Package | Version | MSRV | Use |
| --- | --- | --- | --- |
| `base64` | `0.23.1` | `1.71.0` | Unpadded base64url for tokens, keys, and PKCE |
| `jiff` | `1.0.1` | `1.85` | Timestamp conversion and formatting |
| `serde` | `1.0.230` | `1.71` | Serialization derives for wire types |
| `serde_json` | `1.0.157` | `1.71` | JOSE, administrative, and audit JSON |
| `subtle` | `2.6.1` | `1.41` | Constant-time equality checks |
| `thiserror` | `2.0.21` | `1.77` | Domain errors and `Fault` |
| `zeroize` | `1.9.2` | `1.85` | Erasure of secret buffers |

The `subtle` manifest omits `rust-version`. Its [versioned documentation](https://docs.rs/subtle/2.6.1/subtle/#minimum-supported-rust-version) gives the MSRV.

### Cryptographic Primitives

[`carozo-crypto`](../../crates/carozo-crypto/Cargo.toml) also uses `base64`, `subtle`, `thiserror`, and `zeroize`. Neither pure crate obtains operating system randomness.

| Package | Version | MSRV | Use |
| --- | --- | --- | --- |
| `argon2` | `0.6.0` | `1.85` | Argon2id password verification |
| `ed25519-dalek` | `3.0.0` | `1.85` | Ed25519 for tokens and TLS |
| `hmac` | `0.13.0` | `1.85` | TOTP, DPoP nonces, and the TLS key schedule |
| `ml-dsa` | `0.1.2` | `1.87` | ML-DSA token signatures and PKCS#8 keys |
| `p256` | `0.14.0` | `1.85` | ES256, certificates, and TLS key exchange |
| `p384` | `0.14.0` | `1.85` | ES384, certificates, and TLS key exchange |
| `rsa` | `0.10.0` | `1.87` | External signature and TLS verification |
| `sha1` | `0.11.0` | `1.85` | HMAC-SHA1 for TOTP only |
| `sha2` | `0.11.1` | `1.88` | PKCE, thumbprints, token hashes, and TLS |
| `shake` | `0.1.0` | `1.85` | SHAKE256 for `at_hash` on ML-DSA ID tokens |

### TLS Provider

[`persica-tls`](../../crates/persica-tls/Cargo.toml) enables `ecdh` on `p256` and `p384`. It uses `rustls` with `std` and the [workspace provider](#transport-security-provider-policy).

| Package | Version | MSRV | Use |
| --- | --- | --- | --- |
| `aes-gcm` | `0.11.1` | `1.85` | TLS records and stored ACME keys |
| `chacha20poly1305` | `0.11.0` | `1.85` | TLS records |
| `getrandom` | `0.4.3` | `1.85` | Operating system randomness for TLS and the server |
| `ml-kem` | `0.3.4` | `1.87` | Hybrid TLS groups |
| `rustls` | `0.23.46` | `1.71` | TLS 1.3 and protocol negotiation |
| `x25519-dalek` | `3.0.0` | `1.85` | X25519 and the X25519 hybrid group |

### Server Adapters

[`persica-server`](../../crates/persica-server/Cargo.toml) uses `sqlx` with `runtime-tokio`, `postgres`, `migrate`, and `tls-none`. Enabling HTTPS on a Persica listener leaves the database connection unchanged.

| Package | Version | MSRV | Use |
| --- | --- | --- | --- |
| `bytes` | `1.12.2` | `1.57` | Shared HTTP response buffers |
| `hkdf` | `0.13.0` | `1.85` | Subkeys for ACME key storage in PostgreSQL |
| `http` | `1.5.0` | `1.57.0` | Request methods, headers, and status codes |
| `http-body-util` | `0.1.5` | `1.61` | Bounded HTTP body collection |
| `hyper` | `1.12.0` | `1.63` | HTTP/2 and restricted outbound HTTP/1.1 |
| `hyper-util` | `0.1.21` | `1.85` | Tokio adapters for `hyper` |
| `sqlx` | `0.9.1` | `1.94.0` | PostgreSQL pool and migrations |
| `tokio` | `1.54.1` | `1.85` | Async runtime, networking, timers, and signals |
| `tokio-rustls` | `0.26.6` | `1.71` | TLS handshakes and ACME challenge dispatch |
| `toml` | `1.2.2+spec-1.1.0` | `1.85` | Configuration parsing |
| `tracing` | `0.1.44` | `1.65.0` | Structured diagnostics and audit events |
| `tracing-subscriber` | `0.3.23` | `1.65.0` | JSON diagnostics without `env-filter` |
| `webpki-roots` | `1.0.12` | `1.71` | Mozilla trust anchors for outbound HTTPS |
| `x509-cert` | `0.3.1` | `1.87` | Certificate parsing and issuance requests |

## Development Dependency Set

The [test kit](../../crates/persica-testkit/Cargo.toml) declares `h2` and `openidconnect` as normal dependencies. They reach `xtask` through the test kit. The server declares `h2` only for tests, although `hyper` also brings it into the server transitively. The two pure crates, the server, and the test kit declare `proptest` only for tests.

| Package | Version | MSRV | Use |
| --- | --- | --- | --- |
| `h2` | `0.4.20` | `1.63` | HTTP/2 clients and fixture servers |
| `openidconnect` | `4.1.0` | `1.88` | Independent discovery, key, and ID token checks |
| `proptest` | `1.12.0` | `1.88` | Property tests for parsers and state transitions |

Development dependencies also include `getrandom` and `serde_json` in `carozo-crypto`, `x509-cert` in `persica-tls`, and `tokio` with `io-util` in `persica-server`. The test kit also enables `io-util`.

## Transport Security Provider Policy

The [TLS provider](../../crates/persica-tls/src/lib.rs) supplies TLS 1.3 suites and exposes each loaded signing key's public key for certificate matching. It provides no TLS 1.2 or QUIC suites. HTTP handlers require `h2`. Only the [outbound client](../../crates/persica-server/src/outbound_http.rs) can opt into HTTP/1.1 fallback for external key sets and client metadata.

Every workspace crate forbids `unsafe` Rust in its own code. Dependency checks cannot establish whether a third party independently audited an implementation. See the [security policy](../../SECURITY.md).

## Optional Feature Crates

The `legacy-rsa` and `jwe` proposals remain deferred. Neither exists as a Cargo feature. The server uses RSA for verification and uses `aes-gcm` and `hkdf` for stored ACME keys. See [OpenID Connect compatibility](conformance-profile.md#excluded-profile-capabilities) for the limits on signing and encryption.

## Rejected Dependency Candidates

Reconsider these choices only with new architectural evidence. This review list covers direct adoption. [`deny.toml`](../../deny.toml) and the [dependency gate](#core-dependency-allowlist-gate) define the automated checks, including checks on transitive dependencies.

| Area | Excluded candidates | Workspace choice |
| --- | --- | --- |
| Routing and views | `axum`, `actix-web`, `askama`, `maud` | Fixed routes and escaped HTML views |
| Outbound HTTP | `reqwest` | Existing `hyper` and TLS adapters |
| Parsers and errors | `regex`, `anyhow` | Bounded byte scanners, `Outcome`, and `Fault` |
| Tokens | `jsonwebtoken`, `josekit` | JOSE types and verification in `carozo` |
| Time and identifiers | `chrono`, `uuid`, `rand` | `jiff` and base64url identifiers from `getrandom` |
| Storage and caching | `sqlx` with SQLite, `moka` | PostgreSQL, bounded maps, and immutable snapshots |
| Automation | `xshell`, `cargo_metadata` | Standard library processes and Cargo JSON |
| Native providers | `ring`, `aws-lc-rs`, `openssl` | Pure-Rust default build |

The transport and wire format decisions also constrain which libraries fit the workspace.

- The [TLS provider](../adr/0004-implement-pure-rust-tls13-hybrid-pqc-and-http2-transport.md) handles server handshakes, key matching, and hybrid groups. Excluded providers include `rustls-rustcrypto`, `ps-rustcrypto`, `oxitls-adapter-rustls-rustcrypto`, and `embedded-tls`.
- [Certificate management](../adr/0005-support-closed-tls-modes-live-reload-and-pure-rust-acme.md) uses `x509-cert` and handles TLS-ALPN-01 directly. Excluded libraries include `rcgen`, `instant-acme`, `rustls-acme`, and `yacme`.
- [Administrative gRPC](../adr/0013-provide-headless-admin-surface-bounded-proto3-grpc-and-reconciler.md) uses a bounded Proto3 codec over HTTP/2. Excluded libraries include `tonic`, `prost`, `prost-build`, `quick-protobuf`, and `protobuf`.
- [Telemetry](../adr/0014-export-bounded-zero-sdk-telemetry-and-run-offline-verification-gates.md) reuses the Proto3 codec and writes Prometheus text directly. Excluded libraries include `opentelemetry`, `opentelemetry_sdk`, `opentelemetry-otlp`, `metrics`, and `prometheus`.

## Core Dependency Allowlist Gate

Both `cargo xtask gate` and `cargo xtask release` run [`cargo xtask gate-deps`](../../crates/xtask/src/gate_deps.rs). Its first check compares **package names** with [`core-deps.allow`](../../crates/xtask/core-deps.allow). The set must match exactly after removing `carozo` itself, including packages for other targets.

```sh
cargo tree --locked -p carozo --edges normal,build --target all --prefix none --format '{p}'
```

A name found only in the tree requires a dependency review. A name found only in the allowlist means that entry is stale. The [core dependency decision](../adr/0001-enforce-pure-protocol-core-and-dependency-budget.md) explains why a host-only tree is insufficient.

| Check | Rule |
| --- | --- |
| 1. Core graph | Exact set of normal and build dependencies across targets |
| 2. Entropy | No `getrandom` or `rand` in either pure crate's normal or build graph with all features and targets |
| 3. Pure sources | No ambient I/O, system clocks, drivers, runtimes, or entropy sources in the two pure crates |
| 4. Ports | No adapter or library names from the gate's exclusion list in files that declare public traits in `carozo` |
| 5. Server graph | No listed C or assembly tools, native bindings, or regular expression engines in normal and build dependencies across targets |
| 6. HTTP/1.1 | No HTTP/1.1 server. Only `outbound_http.rs` can use the HTTP/1.1 client. Only that file and `http2_transport.rs` can offer its protocol identifier. |
| 7. Publication | [Registry metadata, path versions, and private crates](#workspace-crate-publishability-policy) |
| 8. Advisories | [Verification tool exceptions](#release-dependency-policy) stay outside release graphs |

## Release Dependency Policy

[`deny.toml`](../../deny.toml) permits crates.io as the only registry and excludes Git dependencies. It defines allowed licenses, prohibited crates, and exceptions for specific duplicate versions. It covers all workspace features and includes development dependencies in duplicate checks. Wildcard requirements fail except for unpublished workspace path dependencies.

The [per-change gate](../../crates/xtask/src/gate.rs) checks bans, licenses, and sources offline. The [release check](../../crates/xtask/src/release.rs) also checks advisories and yanked versions with `cargo deny --locked check` and runs `cargo audit`.

Both release tools allow two exceptions for the independent `openidconnect` client.

| Advisory | Path through the verification tools |
| --- | --- |
| [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) | `openidconnect` uses `rsa 0.9.10` for public key verification. |
| [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) | `openidconnect` and its `oauth2` dependency use `chrono`. |

Check 8 rejects every `chrono` version and `rsa` versions before `0.10.0` in normal and build dependencies of the server, TLS provider, and both publishable libraries. It checks all features and targets. Remove each exception from the release tools when the client drops the affected dependency.
