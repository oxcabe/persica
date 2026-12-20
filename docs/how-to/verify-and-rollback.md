# Verify a Persica Build

Run the [per-change checks](#running-per-change-verification-gates) before requesting review. When a change affects runtime behavior, select [the suites that cover it](#selecting-the-checks-to-repeat). Before publication, also run the [full pipeline](#running-runtime-verification-suites), [dependency checks](#running-release-dependency-checks), and [history scan](#checking-the-publication-history).

For an existing deployment, see [Roll Back a Deployment](roll-back-a-deployment.md).

## Entering the Development Environment

From the repository root, [enter the Nix shell](../../CONTRIBUTING.md#development-environment). Check the available commands.

```sh
cargo xtask --help
```

Match the options to the [commands in this checkout](../../crates/xtask/src/main.rs). Run checks as a user who can start a private PostgreSQL cluster. On Linux, keep `ps` and `kill` on `PATH`.

For automatic shell loading with `direnv`, put the following lines in an untracked `.envrc` at the repository root. Review the file before running `direnv allow`.

```sh
watch_file rust-toolchain.toml
use flake
```

Without Nix, use the [pinned compiler](../../rust-toolchain.toml) with `rustfmt` and `clippy`. Install cargo-nextest and cargo-deny for the workspace gate. For the full runtime checks, also install PostgreSQL 18 (`initdb`, `pg_ctl`, `createdb`, `pg_dump`, and `psql`), OpenSSL 3.5 or later, Node.js, kubectl with Kustomize, `protoc`, `grpcurl`, `otelcol`, `prometheus`, and `promtool`.

## Running Per-Change Verification Gates

During development, repeat the smallest check that exercises your change. For example, run `cargo xtask docs` for a Markdown correction or [a shared port suite](../../crates/persica-testkit/README.md) for a storage adapter.

Before review, run the workspace gate.

```sh
cargo xtask gate
```

Look for `gate: ok`. The [gate](../../crates/xtask/src/gate.rs) stops on the first failure. Fix that failure and repeat the gate.

1. Formatting, Clippy, and Rustdoc check the workspace. Warnings fail the Clippy and Rustdoc builds.
2. Nextest runs workspace tests. Cargo runs the doctests separately. If Nextest is unavailable, the gate uses `cargo test --workspace --locked`.
3. Cargo Deny checks bans, licenses, and sources offline. The [dependency gate](../reference/dependencies.md#core-dependency-allowlist-gate) checks workspace boundaries.
4. The [documentation check](../../CONTRIBUTING.md#documentation-changes) validates Markdown and architecture decision records.

The workspace gate skips tests that need a live PostgreSQL server. Use [the database suite](#database-and-replica-changes) for those tests.

## Running Hermetic Flake Checks

On a Nix host, also run the following command. Include new files in Git first so that the flake can see them.

```sh
nix flake check
```

Check the exit status and the systems listed in the output. The [flake](../../flake.nix) checks Nix and Rust formatting, Clippy, Rustdoc, Nextest, doctests, offline dependency policy, workspace boundaries, and documentation for the native system. A cached result can reduce the number of builds. A skipped platform still needs its own verification.

## Running Runtime Verification Suites

Before publication, use a clean checkout on an otherwise idle machine. Competing builds can affect latency and resident memory.

```sh
cargo xtask verify-all
```

The [pipeline](../../crates/xtask/src/verify_all.rs) runs the workspace gate, PostgreSQL, interoperability, operational checks, packaging, strict load tests, and parser tests in order. It uses the standard workload and 2,000 cases per property even when the shell sets `LOAD_*` or `FUZZ_CASES`.

Read the stage summary. A failure stops the sequence. **If a load target fails, the parser tests have yet to run.** Run any remaining stages separately and record their results alongside the original failure. The [recorded measurements](../reference/benchmarks.md) include runs that exceeded the latency budget.

### Selecting the Checks to Repeat

Choose the section for the behavior you changed. Repeat related checks if the change crosses boundaries.

#### Database and Replica Changes

```sh
cargo xtask verify-postgres
```

The [database runner](../../crates/xtask/src/postgres.rs) starts PostgreSQL 18 on a private Unix socket. It runs the live test binaries, checks signing and discovery across replicas, and restores a backup. It also checks readiness when the database becomes read-only or stops. For a manual exercise, [start two replicas](deploy-with-postgresql.md).

#### Client and Transport Changes

```sh
cargo xtask verify-interop
```

The [interoperability runner](../../crates/xtask/src/interop.rs) checks five interfaces. Combine flags to run a subset. For example, `cargo xtask verify-interop --client --node` checks the OpenID Connect client and browser verifier.

- `--client` checks discovery and signing keys with an independent OpenID Connect client.
- `--node` runs the [browser example](../../examples/browser-client/README.md) verifier on a passkey ID token.
- `--pqc` checks hybrid TLS and published keys with OpenSSL.
- `--grpc` exercises administrative calls.
- `--prometheus` checks a live scrape.

For an interactive check, [sign in with Firefox](../tutorials/first-sign-in.md) using the browser shell. For delegated calls, the [MCP example](../../examples/mcp-agent-client/README.md) includes the `serve-cimd` command that hosts the client's metadata.

#### Operations and Deployment Changes

```sh
cargo xtask verify-cloud-scale
```

The [operations runner](../../crates/xtask/src/cloud_scale.rs) checks readiness, reconciliation, pruning, credential and TLS rotation, branding, traces, and Prometheus metrics. It renders the Kubernetes base and managed overlay with `kubectl kustomize` offline. To check a running cluster, follow [the Kubernetes guide](deploy-on-kubernetes.md).

#### Packaging Changes

```sh
cargo xtask package
```

The [packaging check](../../crates/xtask/src/package.rs) confirms [which crates can publish](../reference/dependencies.md#workspace-crate-publishability-policy). It packages both libraries offline in a fresh directory. After Cargo verifies both, the check replaces each `.crate` file in the Cargo target directory under `package/`. It uploads nothing.

Wait for `package: ok` before using the results. A failed check can leave files from an earlier run. To inspect the README that ships with `carozo` in the default target directory, run the following command.

```sh
tar -xOf target/package/carozo-0.1.0.crate carozo-0.1.0/README.md
```

The check also inspects the server dependency tree and builds the server with Nix when available. Use `--cargo-only` for a Cargo release build. It tests health, readiness, HTTP/1.1 refusal, live TLS rotation, and clean shutdown.

Use `nix build .#persica` to build the server alone. Building `.#persica-oci` requires Linux or a Linux builder.

#### Latency and Memory Changes

```sh
cargo xtask load --enforce-targets
```

Compare the output with the [architecture targets](../architecture/architecture.md#quality-requirements-and-performance-targets). For custom traffic, use [local workload controls](../reference/benchmarks.md#local-workload-controls). A custom run can succeed without checking every release target.

#### Parser Changes

```sh
cargo xtask fuzz --cases 2000
```

The [parser runner](../../crates/xtask/src/fuzz.rs) runs property tests and fixed regression cases in both `fuzz_targets` binaries. A positive `--cases` count overrides `FUZZ_CASES`. The summary distinguishes required target names from other tests.

## Running Release Dependency Checks

Run this check separately before publishing. It requires network access to the RustSec advisory database.

```sh
cargo xtask release
```

The [release check](../../crates/xtask/src/release.rs) verifies workspace dependency boundaries first. It then reports results from both `cargo deny --locked check` and `cargo audit`. Review the [two advisory exceptions](../reference/dependencies.md#release-dependency-policy) for the verification tools when changing the client or its dependencies.

Without Nix, install the release tools with the pinned compiler.

```sh
cargo install --locked cargo-deny --version 0.21.0
cargo install --locked cargo-audit --version 0.22.2
```

## Checking the Publication History

From a full Git checkout at the intended commit, scan its history. The command redacts matches in the report.

```sh
gitleaks git --log-opts=HEAD --redact=100 .
```

Review every new finding. [The ignore file](../../.gitleaksignore) identifies individual findings by commit, path, rule, and line. Review the final history again after a squash changes the commit IDs. Keep real credentials out of fixtures and examples.

## Updating the Internal TLS 1.3 Provider

Review the [provider policy](../reference/dependencies.md#transport-security-provider-policy) when changing `persica-tls` or its cryptographic dependencies. Run `cargo xtask verify-all`, `cargo xtask release`, and `nix flake check`. Check each exit status before merging an upgrade.

## Reclaiming Local Build Storage

If old artifacts fill the build directory, `nix run .#sweep` removes Cargo artifacts untouched for more than seven days. The next build can take longer. Use `nix run .#sweep -- --help` to inspect the available options first.
