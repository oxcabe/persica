# Verifying Builds, Running Gates, and Rolling Back

This guide shows how to enter the reproducible development environment, run per-change quality gates and runtime verification suites with `cargo xtask` and Nix, audit release dependencies, upgrade the internal TLS 1.3 provider, stop the server cleanly, and roll back changes. Run these checks from the repository root before merging changes or deploying an updated `persica` binary.

## Entering the Development Environment

You can work either inside the pinned Nix flake environment defined in [flake.nix](../../flake.nix) or with a bare host toolchain matching [rust-toolchain.toml](../../rust-toolchain.toml).

1. Run the following command to enter the default development shell. The flake supplies the pinned compiler, build tools, PostgreSQL 18, OpenSSL, Prometheus, the OpenTelemetry Collector, gRPC tools, Node.js, and kubectl.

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

Without Nix, use Rust 1.94.1 with `rustfmt` and `clippy`. Install cargo-nextest and cargo-deny for the workspace gate. For the full runtime checks, also install PostgreSQL 18 (`initdb`, `pg_ctl`, `createdb`, `pg_dump`, and `psql`), OpenSSL 3.5 or later, Node.js, kubectl with Kustomize, `protoc`, `grpcurl`, `otelcol`, `prometheus`, and `promtool`. Run the checks as a user who can start a private PostgreSQL cluster. On Linux, provide `ps` and `kill` on `PATH`.

## Running Hermetic Flake Checks

Run the hermetic Nix flake checks from the repository root to validate Nix formatting, Rust formatting, Clippy lints, workspace tests, doc tests, offline dependency policy, core purity, and living documentation:

```sh
nix flake check
```

[flake.nix](../../flake.nix) defines the hermetic checks.

- **`nixfmt`:** Runs `nixfmt --check flake.nix`.
- **`fmt`:** Runs `cargo fmt --all --check` through Crane.
- **`clippy`** runs workspace `cargo clippy --all-targets -- -D warnings`.
- **`rustdoc`** builds workspace API documentation with `--no-deps` and treats warnings as errors.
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
3. `cargo doc --workspace --no-deps --locked` with warnings as errors
4. `cargo nextest run --workspace --locked` followed by `cargo test --workspace --doc --locked`. If `cargo-nextest` is unavailable, the gate runs `cargo test --workspace --locked`.
5. `cargo deny --locked --offline check bans licenses sources` against [deny.toml](../../deny.toml)
6. `cargo xtask gate-deps` for the [workspace dependency and architecture checks](../reference/dependencies.md#core-dependency-allowlist-gate)
7. `cargo xtask docs` for links, headings, style, attribution, and Architecture Decision Records

## Running Runtime Verification Suites

Run the full pipeline on a clean checkout before publishing or after a change to runtime behavior, storage, or packaging. Use an otherwise idle machine. A competing build can affect latency and resident memory.

```sh
cargo xtask verify-all
```

The full run stops at the first failing stage and prints elapsed times. It runs the workspace gate, PostgreSQL tests, interoperability checks, operational checks, packaging, load tests with the [architecture targets](../architecture/architecture.md), and both property suites. It uses the default load and 2,000 cases per property even when the shell sets `LOAD_*` or `FUZZ_CASES`. Run the [release dependency checks](#running-release-dependency-checks) and [history scan](#checking-the-publication-history) separately.

To repeat a single stage, run the corresponding command.

```sh
cargo xtask verify-postgres
cargo xtask verify-interop
cargo xtask verify-cloud-scale
cargo xtask package
cargo xtask load --enforce-targets
cargo xtask fuzz
```

The flake exposes the same checks as Nix applications. Build `persica-oci` on a Linux host or with a Linux builder.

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

### Selecting the Checks to Repeat

- `verify-postgres` creates a PostgreSQL 18 cluster on a private Unix socket. It runs the six live test binaries, checks signing and discovery across two replicas, restores a backup, and tests readiness during read-only operation and shutdown.
- `verify-interop` runs all five checks by default. The independent OpenID Connect client checks discovery and JWKS (`--client`). Node.js runs the sample browser verifier against a passkey ID token (`--node`). The remaining options check hybrid TLS and published keys with OpenSSL (`--pqc`), administrative RPCs (`--grpc`), and a live metrics scrape (`--prometheus`). Combine options to run a subset.
- `verify-cloud-scale` uses `kubectl kustomize` to render the Kubernetes base and managed overlay offline. It also checks local readiness, reconciliation and pruning, credential and TLS rotation, branding, traces, and Prometheus metrics. For live cluster checks, follow [Deploying Persica on Kubernetes](deploy-on-kubernetes.md).
- `package` checks the [crate publication policy](../reference/dependencies.md#workspace-crate-publishability-policy) and packages both libraries offline. It builds the server with Nix when available. Use `--cargo-only` for a Cargo release build. It checks health and readiness, HTTP/1.1 refusal, live TLS rotation, and clean shutdown.
- `load --enforce-targets` checks both storage modes at the standard load. Use `load` for local measurements or `load --skip-postgres` for in-memory checks alone. See [Performance Benchmarks](../reference/benchmarks.md) for the controls and units.
- `fuzz` runs the parser property tests and fixed regression cases in both `fuzz_targets` binaries. Set a positive count with `--cases` or `FUZZ_CASES`. The command-line option takes precedence. The summary counts required target names separately from other tests.

For local MCP walkthroughs, `cargo xtask serve-cimd --listen <addr> --cert <path> --key <path>` also serves a local TLS 1.3 HTTP/2 Client ID Metadata Document host.

## Running Release Dependency Checks

Run `cargo xtask release` in addition to `cargo xtask verify-all` before publishing. The release check requires network access to the RustSec advisory database. It runs `gate-deps` before `cargo deny --locked check` and `cargo audit`.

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

Use the pinned tools with Rust `1.94.1`. The [release dependency policy](../reference/dependencies.md#release-dependency-policy) describes the two advisory exceptions for verification tools.

## Checking the Publication History

From a full Git checkout, scan the history of the commit that you intend to publish. The command redacts matched values from the report.

```sh
gitleaks git --log-opts=HEAD --redact=100 .
```

Review every new finding. The [.gitleaksignore](../../.gitleaksignore) file identifies individual findings by commit, path, rule, and line. A new commit that changes a fixture or example requires a fresh review. Keep production credentials out of examples, tests, and reports.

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

Match the rollback to the state that changed.

- **Process configuration**. Restore the previous TOML file and restart each replica. In memory mode, the server rebuilds its initial registrations from that file.
- **PostgreSQL registrations**. Startup inserts missing clients, principals, and trusted issuers. It preserves existing rows. Restore the desired state through the [administrative API](operate-admin-api-and-metrics.md) or [declarative reconciliation](../reference/configuration.md#declarative-reconciliation). Remove obsolete seed entries from every replica before deleting their stored registrations.
- **Binary changes**. Redeploy a previous binary only if it accepts the current migration history and configuration. If it requires an older schema, [restore the matching pre-upgrade backup](backup-and-restore.md) into a separate database. Never edit the migration ledger to force a downgrade.

Check `/readyz` and verify the affected flow before returning a replica to service.
