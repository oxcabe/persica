# Contributing to Persica

Contributions to Persica and Carozo are welcome, from documentation improvements and conformance tests to protocol features and bug fixes. Open an issue before starting large architectural or protocol changes so maintainers can align on scope, purity boundaries, and design tradeoffs early.

This guide defines the contributor workflow, development environment, verification gates, core purity rules, documentation standards, and Git conventions.

## Development Environment

Enter the reproducible Nix development shell from [flake.nix](flake.nix) to obtain the pinned Rust `1.94.1` toolchain from [rust-toolchain.toml](rust-toolchain.toml), the `mbx` Cargo shim, and all local test tools. Do not install secondary toolchain managers alongside Nix.

```sh
nix develop
command -v cargo
mbx doctor
```

Use `nix develop .#ide` when your editor requires `rust-src` and `rust-analyzer`. Verify that `command -v cargo` resolves under `libexec/mbx` and that `mbx doctor` reports healthy cache state before running builds or tests.

## Verification Gates

Run the per-change verification gate from the repository root before marking any change ready for review:

```sh
cargo xtask gate
```

On Nix hosts, also run `nix flake check` to verify formatting, lints, API documentation, tests, offline dependency checks, core purity, and documentation hermetically. See [Verifying Builds, Running Gates, and Rolling Back](docs/how-to/verify-and-rollback.md) for the exact check breakdown and the targeted runtime suites (`verify-all`, `verify-postgres`, `verify-interop`, `verify-cloud-scale`, `package`, `load`, `fuzz`, and `release`).

Implement all repository automation and verification checks in `crates/xtask` or native Rust integration tests. Never add shell scripts or embedded Python verification scripts.

## Core Purity and Delivery Standards

One architectural rule outranks every other rule in this repository: `carozo` and `carozo-crypto` perform zero IO, draw zero ambient entropy, and never depend on `persica-*`. Pass clocks, randomness, and storage as explicit parameters through port traits declared in `carozo` and implemented by adapters in `persica-server`.

Every contribution must satisfy the following engineering and delivery standards:

- **Strict dependency budget:** Match `carozo` transitive dependencies exactly to [crates/xtask/core-deps.allow](crates/xtask/core-deps.allow), and record every direct dependency with its verified version and MSRV in [Dependencies Reference](docs/reference/dependencies.md). Never weaken [clippy.toml](clippy.toml), [deny.toml](deny.toml), or `cargo xtask gate-deps`.
- **Safety and parser bounds:** Preserve `#![forbid(unsafe_code)]` and `missing_docs = "deny"` across every crate. Write bounded linear byte scanners for all parsers, keep default builds free of C and assembly crates, and respect [Rejected Dependency Candidates](docs/reference/dependencies.md#rejected-dependency-candidates).
- **Explicit result and audit channels:** Separate protocol outcomes (`Outcome<T>`) from internal failures (`Fault`), and return security audit events inside `#[must_use]` `Decision<T>`. Preserve constant-time authentication parity, zeroize secret material on drop, and escape HTML values in rendering adapters.
- **Thin vertical slices and Definition of Done:** Deliver focused, reviewable vertical slices. A slice is complete only when unit, property, and `persica-testkit` async port conformance tests pass on a real async runtime, living documentation matches present behavior, and `cargo xtask gate` succeeds cleanly.

## Documentation Structure and Style

Persica organizes reader-facing documentation by Diátaxis quadrant so that each fact lives in one canonical location. Keep living documentation synchronized through a three-stage delivery flow: code iteration, dedicated documentation pass, and clean-checkout review. Rewrite existing prose to reflect present truth rather than appending caveats.

| Directory | Diátaxis quadrant | Purpose |
| --- | --- | --- |
| `docs/tutorials/` | Tutorial | Guided, repeatable learning exercises for first-time readers |
| `docs/how-to/` | How-to guide | Step-by-step operational, integration, and rollback procedures |
| `docs/reference/` | Reference | Authoritative schemas, endpoints, specifications, benchmarks, and dependency audits |
| `docs/architecture/` | Explanation and arc42 | System structure, domain model, port contracts, and threat model |

All Markdown files, ADRs, CLI messages, HTML copy, error strings, and Rust doc comments follow the Red Hat Technical Writing Style Guide (Edition 7.1). Use active voice, present tense, zero contractions, zero em dashes, zero Latin abbreviations, zero optional plurals, and multi-word headings outside `CHANGELOG.md`. Run `cargo xtask docs` to verify links, anchors, style rules, ADR integrity, and attribution hygiene.

Publish a new Architecture Decision Record only when a change meets one of the six durable categories in [When a Record Is Required](docs/adr/README.md#when-a-record-is-required). Record implementation details and routine refactors in code comments and commit messages instead.

## Branch and Commit Conventions

Follow conventional Git naming and clean integration practices across every pull request:

- **Branches:** Name branches `<type>/<kebab-case-slug>` using `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `build`, or `chore`.
- **Commits:** Format commit subjects as `<type>(<scope>): <summary>` in imperative mood, lowercase, 72 characters or fewer, with no trailing period. Valid scopes are `carozo`, `crypto`, `tls`, `server`, `testkit`, `xtask`, `ci`, `docs`, `agents`, `deps`, `nix`, and `examples`. Mark breaking changes with `!` before the colon and a `BREAKING CHANGE:` footer.
- **Integration:** Integrate changes onto `main` through clean merges or squash commits without non-conventional messages or local harness files.
- **Workspace rules:** Consult [Agent and Contributor Guide](AGENTS.md) for workspace boundary rules and verification commands.
