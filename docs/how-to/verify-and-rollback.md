# Verifying Builds, Running Gates, and Rolling Back

This guide shows how to enter the reproducible development environment, run per-change quality gates and runtime verification suites with `cargo xtask` and Nix, audit release dependencies, upgrade the internal TLS 1.3 provider, stop the server cleanly, and roll back changes. Run these checks from the repository root before merging changes or deploying an updated `persica` binary.

## Entering the Development Environment

You can work either inside the pinned Nix flake environment defined in [flake.nix](../../flake.nix) or with a bare host toolchain matching [rust-toolchain.toml](../../rust-toolchain.toml).

1. Enter the default Nix development shell to obtain Rust 1.94.1, `mbx` (`mr-boxington` Cargo shim on `PATH`), `cargo-nextest`, `cargo-deny`, `cargo-audit`, `cargo-sweep`, `gitleaks`, PostgreSQL 18, OpenSSL, Prometheus (`prometheus` and `promtool`), OpenTelemetry Collector (`otelcol`), `curl`, `grpcurl`, `protobuf` (`protoc`), Python 3, and `nixfmt`:

```sh
nix develop
```

Verify that `command -v cargo` resolves under `libexec/mbx`, and run `mbx doctor` to check local build cache health.

2. Enter the IDE development shell when your editor requires `rust-src`, `rust-analyzer`, and `RUST_SRC_PATH`:

```sh
nix develop .#ide
```

3. Optionally enable automatic shell loading with `direnv` by creating an untracked `.envrc` file in the repository root and running `direnv allow`. Never commit `.envrc` to Git:

```sh
watch_file rust-toolchain.toml
use flake
```

Contributors without Nix can run bare `cargo --locked` commands with Rust 1.94.1 (`rustfmt` and `clippy` installed), `cargo-nextest`, `cargo-deny`, `curl` with TLS 1.3 and HTTP/2 support, and local PostgreSQL 18 utilities (`initdb`, `pg_ctl`, `createdb`, `pg_dump`, and `psql`).

## Running Hermetic Flake Checks

Run the hermetic Nix flake checks from the repository root to validate Nix formatting, Rust formatting, Clippy lints, workspace tests, doc tests, offline dependency policy, core purity, and living documentation:

```sh
nix flake check
```

This command runs all eight hermetic checks defined in [flake.nix](../../flake.nix):

- **`nixfmt`:** Runs `nixfmt --check flake.nix`.
- **`fmt`:** Runs `cargo fmt --all --check` through Crane.
- **`clippy`:** Runs workspace `cargo clippy --all-targets -- -D warnings`.
- **`nextest`:** Runs `cargo nextest` across the workspace with `--profile ci`.
- **`doctest`:** Runs workspace Rust documentation tests.
- **`deny`:** Runs offline `cargo deny --locked --offline` for `bans`, `licenses`, and `sources` against [deny.toml](../../deny.toml).
- **`gate-deps`:** Runs `xtask gate-deps --root .` offline.
- **`docs`:** Runs `xtask docs --root .` against all living Markdown files and Architecture Decision Records.

## Running Per-Change Verification Gates

Run the per-change verification gate from the repository root before reporting any change as complete:

```sh
cargo xtask gate
```

On a Nix host, you can run the same gate with one flake application:

```sh
nix run .#gate
```

`cargo xtask gate` runs the following checks in fail-fast order:

1. `cargo fmt --all --check`
2. `cargo clippy --workspace --all-targets --locked -- -D warnings`
3. `cargo nextest run --workspace --locked` followed by `cargo test --workspace --doc --locked` (falling back to `cargo test --workspace --locked` when `cargo-nextest` is not installed)
4. `cargo deny --locked --offline check bans licenses sources` against [deny.toml](../../deny.toml)
5. `cargo xtask gate-deps` ([crates/xtask/src/gate_deps.rs](../../crates/xtask/src/gate_deps.rs)), which matches `carozo` transitive dependencies against [crates/xtask/core-deps.allow](../../crates/xtask/core-deps.allow), refuses entropy crates in pure crates, scans pure sources for ambient IO or technology names, enforces strictly HTTP/2-only inbound listeners, verifies workspace publishability policy, and rejects C, assembly, or `regex` crates in `persica-server`
6. `cargo xtask docs` ([crates/xtask/src/docs.rs](../../crates/xtask/src/docs.rs)), which verifies relative links, heading anchors, ADR audience isolation, ADR structure, Red Hat style rules, planning-leak guards, and undercover attribution hygiene

## Running Runtime Verification Suites

When a change affects server runtime behavior, protocol flows, operational controls, multi-factor authentication, service accounts, post-quantum cryptography, performance, packaging, or PostgreSQL persistence, run the full verification pipeline or targeted `cargo xtask` subcommands from the repository root:

```sh
cargo xtask verify-all
```

To run individual runtime verification suites, invoke any subcommand directly:

```sh
cargo xtask verify-postgres
cargo xtask verify-interop
cargo xtask verify-cloud-scale
cargo xtask package
cargo xtask load
cargo xtask fuzz
```

On a Nix host, build the `persica` binary or reproducible Linux OCI image, or run the full or targeted verification apps with PostgreSQL 18, Prometheus, OpenTelemetry Collector, OpenSSL, `grpcurl`, and `protobuf` supplied automatically:

```sh
nix build .#persica
nix build .#persica-oci
nix run .#verify-all
nix run .#verify-postgres
nix run .#verify-interop
nix run .#verify-cloud-scale
nix run .#check-package
nix run .#check-load
nix run .#check-fuzz
```

Each `cargo xtask` verification suite validates TLS 1.3 with ALPN `h2` against an explicit CA certificate and exercises a distinct operational surface:

- **`cargo xtask verify-postgres` (`nix run .#verify-postgres`):** Launches an ephemeral PostgreSQL 18 cluster over a private Unix domain socket and runs all six ignored PostgreSQL integration test binaries (`postgres_conformance`, `e2e_persistence_pg`, `e2e_mfa`, `e2e_services_dpop`, `e2e_workloads`, and `e2e_mcp_agents`). It also proves idempotent `persica migrate` runs, verifies `pg_dump` and `psql` backup and restore continuity across grants, TOTP factors, recovery codes, pending challenges, PAR requests, and `private_key_jwt` service accounts, and confirms that `/readyz` returns HTTP `503` when PostgreSQL stops.
- **`cargo xtask verify-interop` (`nix run .#verify-interop`):** Runs external-tool interoperability checks against live `persica` processes, with optional `--pqc`, `--grpc`, `--prometheus`, and `--node` selectors. It tests OpenSSL 3.5+ `s_client` RFC 10024 hybrid TLS 1.3 (`X25519MLKEM768` and `SecP384r1MLKEM1024`) and RFC 9964 `AKP` JWKS verification, `protoc` compilation of [admin.proto](../../proto/persica/admin/v1/admin.proto) and [health.proto](../../proto/grpc/health/v1/health.proto) with live `grpcurl` calls against `persica.admin.v1.AdminService`, `promtool check metrics` with a live Prometheus TLS 1.3 HTTP/2 scrape, and browser ID token cross-checking when `node` is on `PATH`.
- **`cargo xtask verify-cloud-scale` (`nix run .#verify-cloud-scale`):** Validates Kubernetes base manifests under `deploy/kubernetes/base` with zero rendered `Secret` objects, confirms startup refusal of non-loopback cleartext PostgreSQL URLs, starts ephemeral PostgreSQL 18, `otelcol`, and `prometheus` instances, and verifies idempotent `persica reconcile` (including `--prune`). It also tests live `SIGHUP` rotation of `admin.token_verifier` with fail-closed rollback, file-mtime and `SIGHUP` TLS certificate rotation, bounded `/assets/override.css` and escaped title branding under strict CSP, live OTLP trace export with W3C `traceparent` propagation, and live Prometheus `/metrics` scraping.
- **`cargo xtask package` (`nix run .#check-package`):** Verifies the workspace publishability policy (`carozo` and `carozo-crypto` publishable; `persica-tls`, `persica-server`, `persica-testkit`, and `xtask` set to `publish = false`), runs offline `cargo package` for `carozo-crypto` and `carozo`, confirms zero C or assembly crates enter `persica-server`, and builds the packaged release binary (`nix build .#persica` when available, or `cargo build --release` with `--cargo-only`). It then proves live `/healthz`, `/readyz`, HTTP/1.1 refusal, `SIGHUP` TLS certificate rotation, and clean `SIGTERM` shutdown.
- **`cargo xtask load` (`nix run .#check-load`):** Builds and runs the release-mode `load-test` benchmark against a release `persica` binary in both in-memory and live PostgreSQL 18 modes (pass `--skip-postgres` to run the in-memory baseline alone), verifying latency, throughput, startup, `RateLimiter` contention, audit sink integrity, and memory budgets in [Performance Benchmarks](../reference/benchmarks.md) and [System Architecture](../architecture/architecture.md).
- **`cargo xtask fuzz` (`nix run .#check-fuzz`):** Runs all 22 deterministic `proptest` parser, cryptographic, hybrid TLS key-exchange, Proto3 wire, gRPC framing and timeout, W3C `traceparent`, static `override.css`, X.509 certificate, and SSRF guard fuzz targets across `persica-testkit` and `persica-server` (default `--cases 2000`).
- **`cargo xtask verify-all` (`nix run .#verify-all`):** Executes `gate`, `verify-postgres`, `verify-interop`, `verify-cloud-scale`, `package`, `load`, and `fuzz` sequentially and prints per-stage wall-clock timing totals.

For local MCP walkthroughs, `cargo xtask serve-cimd --listen <addr> --cert <path> --key <path>` also serves a local TLS 1.3 HTTP/2 Client ID Metadata Document host.

## Running Release Dependency Checks

Run the release dependency check before cutting a release. This check is separate from per-change gates because it requires network access to the RustSec advisory database.

Run the check through `cargo xtask` or the Nix flake application:

```sh
cargo xtask release
```

```sh
nix run .#check-release
```

On a bare host without Nix, install the pinned tools before running `cargo xtask release`:

```sh
cargo install --locked cargo-deny --version 0.21.0
cargo install --locked cargo-audit --version 0.22.2
cargo xtask release
```

Pin `cargo-deny` to `0.21.0` because `cargo-deny` 0.22 and later require a Rust compiler newer than Rust 1.94.1. This command runs `cargo deny --locked check` against [deny.toml](../../deny.toml) and `cargo audit` against `Cargo.lock`, ignoring only the two development-only `persica-testkit` advisories (`RUSTSEC-2023-0071` and `RUSTSEC-2026-0543`). See [Workspace Dependency Budget and Policy Reference](../reference/dependencies.md) for the rationale behind each policy entry.

## Updating the Internal TLS 1.3 Provider

The server terminates TLS 1.3 using the internal pure-Rust `crates/persica-tls` workspace crate over audited RustCrypto and dalek crates, keeping the default build free of C and assembly (see [Workspace Dependency Budget and Policy Reference](../reference/dependencies.md)). When updating `crates/persica-tls` or its underlying cryptographic dependencies in `Cargo.toml` and `Cargo.lock`, run the complete verification pipeline plus release audit and hermetic flake checks from the repository root:

```sh
cargo xtask verify-all
cargo xtask release
nix flake check
```

Confirm that every command exits with status `0` before deploying or merging the upgrade.

## Reclaiming Local Build Storage

The root [Cargo.toml](../../Cargo.toml) configures `[profile.dev]` with `debug = "line-tables-only"` for workspace crates and `debug = false` for dependencies, preserving file-and-line panic backtraces while reducing debug artifact size. Because Cargo does not automatically delete superseded dependency fingerprints across sessions, prune stale build artifacts periodically:

```sh
nix run .#sweep
```

By default, `nix run .#sweep` runs `cargo sweep --time 7` to remove artifacts untouched for more than 7 days. Pass custom flags after `--` (for example, `nix run .#sweep -- --time 1` or `nix run .#sweep -- --installed`), or run `cargo sweep --time 7` directly inside `nix develop`. On Nix hosts, run `nix store gc` periodically to reclaim unreferenced package derivations built by `cargo xtask package`.

## Stopping the Server Cleanly

Send `SIGINT` with `Ctrl+C` in an interactive terminal, or send `SIGTERM` with `kill` from a service manager or container runtime. The server stops accepting new connections, drains in-flight requests within a 5-second deadline, and disconnects any peer still open at that deadline. When `[store]` is enabled, the process stops the PostgreSQL pruning task, closes the database pool, prints a `"stopped"` JSON record, and exits with status `0`.

## Reversing Configuration and Binary Changes

Rollback follows two distinct paths depending on whether the change touched configuration or compiled code:

- **Configuration rollback:** Configuration lives in one TOML file. Restore the previous TOML file and restart `persica`. Removing `[[clients]]` and `[principals]` immediately prevents the authorization endpoint from registering any client or admitting any sign-in.
- **Binary and transport rollback:** This build provides no cleartext transport mode and no option that disables TLS 1.3, connection bounds, cookie attributes, compiled HTML pages, or release policy enforcement. To reverse a binary, transport, or dependency change, redeploy the previous `persica` binary built from the previous `Cargo.lock`.
