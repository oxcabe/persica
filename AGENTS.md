# Agent and Contributor Guide

Read this guide before editing code, documentation, or specifications. This document states the working rules for Persica, while [System Architecture](docs/architecture/architecture.md), [Domain Model](docs/architecture/domain-model.md), [Ports and Adapters](docs/architecture/ports-and-adapters.md), [Threat Model](docs/architecture/threat-model.md), [Dependencies Reference](docs/reference/dependencies.md), [Specifications Reference](docs/reference/specifications.md), and [Contributing Guide](CONTRIBUTING.md) hold canonical details.

## Workspace Crates and Product Scope

The Cargo workspace enforces strict one-way dependencies across six crates:

- **`crates/carozo`:** Pure OAuth 2.1 and OpenID Connect protocol core, domain types, JOSE codec, and port traits with zero IO
- **`crates/carozo-crypto`:** Pure-Rust signing, verification, digest, and password primitives with zero entropy dependencies
- **`crates/persica-tls`:** Pure-Rust TLS 1.3 `CryptoProvider` with RFC 10024 hybrid post-quantum key exchange
- **`crates/persica-server`:** Deployable server binary (`persica`), CLI, configuration loader, HTTP/2 and gRPC adapters, storage adapters, and minimal end-user SSO and consent HTML views
- **`crates/persica-testkit`:** Shared async port conformance suites, adversarial corpus, parser property tests, and verification suites
- **`crates/xtask`:** Pure-Rust workspace automation, verification gates, and runtime evidence runner (`cargo xtask`)

Administration is strictly headless (REST, gRPC, declarative `persica reconcile`, CLI, and future IaC providers). Never design, scaffold, or propose an admin web dashboard. The only browser-facing UI is the minimal end-user authentication and consent surface.

Implement all repository automation, verification gates, and interop orchestration in `crates/xtask` or native Rust integration tests. Never create `.sh` scripts or embedded Python verification scripts. Continuous integration workflows live in `.github/` and invoke `cargo xtask` and `nix flake check`. Ignore local harness directories such as `.pi/`, and never commit harness state files.

## Required Skills

Load and apply these skills whenever a task touches their domain:

- **`technical-writing`:** Apply the Red Hat Technical Writing Style Guide (Edition 7.1) to all Markdown files, ADRs, CLI messages, HTML copy, error strings, and Rust documentation comments.
- **`docs-architect`:** Apply Diátaxis, arc42, and single-owner fact discipline when structuring or rewriting living documentation.
- **`software-design`:** Apply deep-module and boundary discipline when designing modules, traits, or refactors.
- **`rust-engineering`:** Apply idiomatic ownership, concurrency, and MSRV rules when editing Rust crates or Cargo manifests.

## Core Purity and Architectural Boundaries

One rule outranks every other rule in this repository: `carozo` and `carozo-crypto` perform no IO and never depend on `persica-*`.

- Pass time, randomness, and storage as explicit parameters into `carozo` and `carozo-crypto`. Never depend on an async runtime, HTTP stack, database driver, logger, or entropy crate in either crate.
- Keep `clippy::disallowed_methods` enabled through [clippy.toml](clippy.toml) in pure crates. Do not weaken [clippy.toml](clippy.toml), [deny.toml](deny.toml), or `cargo xtask gate-deps` to pass a check.
- Match `carozo` transitive dependencies exactly to [crates/xtask/core-deps.allow](crates/xtask/core-deps.allow), and record every direct dependency with its verified version and MSRV in [Dependencies Reference](docs/reference/dependencies.md). Preserve the strict dependency budget: do not add `reqwest`, `tonic`, `askama`, `maud`, `xshell`, or `cargo_metadata`.
- Declare driven port traits in `carozo`, and implement IO adapters in `persica-server`. Keep port signatures and doc comments free of database engines, file formats, wire protocols, HTTP headers, or vendors.
- Check the three existence tests in [Ports and Adapters](docs/architecture/ports-and-adapters.md) before adding a port. Define one port method per atomic aggregate transition, never pass transaction handles, and test every port through `persica-testkit` on a real async runtime rather than a `Waker::noop()` spin loop.
- Use `principal` as the domain term per [Domain Model](docs/architecture/domain-model.md). Confine wire names such as `username` to protocol parsers.
- Return security events from `carozo` inside `#[must_use]` `Decision<T>`, and emit every returned `AuditTrail` from `persica-server` handlers.
- Escape HTML values in `persica-server` rendering adapters rather than restricting domain alphabets in `carozo`.

## Rust and Security Conventions

Apply these coding and security rules across every crate:

- Use Rust Edition 2024 with MSRV `1.94` and the pinned compiler in [rust-toolchain.toml](rust-toolchain.toml). Changing either floor requires an ADR.
- Enforce `unsafe_code = "forbid"` and `missing_docs = "deny"` through workspace lints in [Cargo.toml](Cargo.toml). Write interface comments before method bodies, and state the security invariant on every public item.
- Prefer distinct newtypes and closed enums so that invalid states remain unrepresentable. Delete unreachable variants and dead branches immediately.
- Use exactly two result channels: `Outcome<T>` for protocol outcomes and `Fault` for internal or capability failures. Never add `anyhow`, and never convert a `Fault` into an HTTP `200` or `400` response.
- Write bounded linear byte scanners for all parsers. Never add `regex`, C crates, or assembly crates to default builds.
- Preserve constant-time authentication parity, zeroize secret material on drop, reap spawned tasks continuously, and enforce memory, concurrency, and idle bounds on every listener.

## Verification Gates and Toolchain

Use `nix develop` (or `nix develop .#ide` for `rust-src` and `rust-analyzer`) from [flake.nix](flake.nix) for the pinned Rust `1.94.1` toolchain, `mbx` (`mr-boxington` Cargo shim on `PATH`), `cargo-nextest`, `cargo-deny`, `cargo-audit`, `gitleaks`, PostgreSQL 18, OpenSSL, Prometheus, and `otelcol`. Do not add secondary toolchain managers alongside Nix. Verify that `command -v cargo` resolves under `libexec/mbx`, and run `mbx doctor` to check local cache health.

Run the per-change gate before reporting any change as complete:

```sh
cargo xtask gate
```

This command runs `cargo fmt --all --check`, workspace Clippy and Rustdoc with warnings as errors, `cargo nextest run --workspace --locked` plus doc tests, offline `cargo deny` against [deny.toml](deny.toml), `cargo xtask gate-deps`, and `cargo xtask docs`. On Nix hosts, also run `nix flake check` to verify `nixfmt`, `fmt`, `clippy`, `rustdoc`, `nextest`, `doctest`, offline `deny`, `gate-deps`, and `docs` hermetically.

When a change affects runtime behavior, protocol flows, packaging, persistence, or operations, run the full or targeted Rust verification suites:

```sh
cargo xtask verify-all
cargo xtask verify-postgres
cargo xtask verify-interop
cargo xtask verify-cloud-scale
cargo xtask package
cargo xtask load
cargo xtask fuzz
cargo xtask release
```

Report every command that ran and its exact outcome. Never report an unrun check as passing.

## Documentation and Decision Discipline

Keep living documentation synchronized through the three-stage delivery flow in [Contributing Guide](CONTRIBUTING.md): code iteration, dedicated documentation pass, and clean-checkout review.

- Run `cargo xtask docs` to verify relative links, heading anchors, ADR structure, Red Hat style rules, and attribution hygiene.
- Accepted Architecture Decision Records in `docs/adr/` are immutable; supersede an existing decision with a new record instead of rewriting it.
- Write an ADR in [Architecture Decision Records](docs/adr/README.md) only for the six durable categories listed in that index. Record implementation details and review refactors in code comments and commit messages instead.
- Keep each fact in one canonical document, write user-facing pages as present truth, and rewrite existing prose instead of appending caveats.

## Working Modes and Sub-Agents

Separate planning from execution, and verify every factual claim against lockfiles, [Specifications Reference](docs/reference/specifications.md), [rust-toolchain.toml](rust-toolchain.toml), or direct command output.

- **Planning mode:** Analyze options, lead with a recommendation, explain the reasoning, name the rejected alternative, and write no code unless asked.
- **Building mode:** Deliver thin vertical slices that satisfy the Definition of Done in [Contributing Guide](CONTRIBUTING.md).
- **Sub-agents:** Assign exclusive file paths and an isolated git worktree to each write sub-agent. Keep shared normative documents under single ownership, inspect every diff directly, and re-run verification gates yourself before integration.

## Git Hygiene and Undercover Policy

Follow conventional Git hygiene and strict undercover mode across every file, branch, comment, and commit.

- **Branches:** Name branches `<type>/<kebab-case-slug>` using `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `build`, or `chore`. Delete temporary worktree branches after integration.
- **Commits:** Format messages as `<type>(<scope>): <summary>` in imperative mood, lowercase, 72 characters or fewer, with no trailing period. Valid scopes are `carozo`, `crypto`, `tls`, `server`, `testkit`, `xtask`, `ci`, `docs`, `agents`, `deps`, `nix`, and `examples`. Mark breaking changes with `!` before the colon and a `BREAKING CHANGE:` footer.
- **Landing changes:** Integrate onto `main` through a clean merge or squash commit without preserving tool-named branches or non-conventional messages.
- **Undercover policy:** Write every artifact as an ordinary human contributor. Never add AI, assistant, model, agent, or tool attribution, `Co-authored-by` trailers for AI tools, or "generated with" footers in any commit, branch, comment, or document.
