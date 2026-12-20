# Contributing to Persica

For a documentation correction, test, or bug fix, open a focused pull request. Discuss large architectural or protocol changes in an issue before you start. Follow the [security policy](SECURITY.md) for private reports.

For your first change, [trace a request](crates/persica-server/README.md), [choose a test](crates/persica-testkit/README.md), or [find the page to update](docs/README.md). See the [build verification guide](docs/how-to/verify-and-rollback.md) for additional tools and release checks.

## Development Environment

From the repository root, enter the [Nix development shell](flake.nix). It supplies the [pinned Rust toolchain](rust-toolchain.toml), the `mbx` Cargo shim, and the verification tools.

```sh
nix develop
```

In that shell, check the compiler wrapper and build cache.

```sh
command -v cargo
mbx doctor
```

Check that the Cargo path ends in `libexec/mbx/cargo` and that the cache has no failures. Use `nix develop .#ide` if your editor needs `rust-src` and `rust-analyzer`. Use `nix develop .#browser` for the [interactive sign-in](docs/tutorials/first-sign-in.md). Do not install a second toolchain manager alongside Nix.

## Documentation Changes

Give each page one job. Use the [documentation index](docs/README.md) to find the page that owns the answer. Use [Diátaxis](https://diataxis.fr/) for reader tasks and [arc42](https://docs.arc42.org/) for architecture.

- Guide a beginner to a visible result in `docs/tutorials/`.
- Help a reader complete a specific task in `docs/how-to/`. Include prerequisites, a check, and recovery steps for changes to stored state.
- Define exact options, defaults, and responses in `docs/reference/`.
- Explain design choices and tradeoffs in `docs/architecture/`.

Update the existing explanation when behavior changes. Keep each fact in one canonical place. Include the values and precautions a reader needs at the point of use. Link to the full contract for details. For instance, a rotation procedure needs the name and current status of the key. The [key reference](docs/reference/admin-api.md#signing-keys) owns the full list of response fields.

Run `cargo xtask docs` while you edit. It checks Markdown at the root and under `crates/`, `deploy/`, `docs/`, and `examples/`. The offline checks cover relative links, GitHub file and directory links to this repository on `main`, heading anchors, style, decision records, and attribution.

Follow the Red Hat Technical Writing Style Guide (edition 7.1) for Markdown, Rust documentation, CLI messages, HTML, and errors. Use active voice and present tense. Omit contractions, em dashes, Latin abbreviations, and optional plurals. Use descriptive multiword headings. The root and crate README titles can use just the product or crate name. Keep the standard headings in `CHANGELOG.md`.

Leave accepted architecture decision records intact. Add a record only for a change that meets the [decision criteria](docs/adr/README.md#when-a-record-is-required). Explain implementation details in comments and commit messages.

## Code Changes

Keep `carozo` and `carozo-crypto` independent of `persica-*`. They perform no I/O and draw no ambient entropy. Callers supply time, randomness, and storage. Implement I/O adapters in `persica-server`.

- Match the transitive dependencies of `carozo` to the [allowlist](crates/xtask/core-deps.allow). Record the verified version and minimum Rust version of each direct dependency in the [dependency reference](docs/reference/dependencies.md). Keep [Clippy](clippy.toml), [dependency policy](deny.toml), and `cargo xtask gate-deps` strict.
- Preserve `unsafe_code = "forbid"` and `missing_docs = "deny"`. Use bounded linear byte scanners. Keep the default build free of C and assembly crates. Review the [excluded dependencies](docs/reference/dependencies.md#rejected-dependency-candidates) before adding a crate.
- Keep protocol outcomes (`Outcome<T>`) separate from internal failures (`Fault`). Return audit events in `#[must_use]` decisions and emit the trail in the server. Preserve constant-time authentication parity, zeroize secrets on drop, and escape values when rendering HTML.
- Implement automation in `crates/xtask` or native Rust integration tests. Do not add shell scripts or embedded Python verification scripts.

## Verification Gates

During development, run the [checks for your change](docs/how-to/verify-and-rollback.md#selecting-the-checks-to-repeat). Include unit and property tests for new behavior. Test ports with the shared conformance suites on a real async runtime.

Make a dedicated documentation pass after changing the implementation. Then review the committed change from a clean checkout.

1. Open the entry page a reader would find first. Check links and diagrams at narrow and desktop widths.
2. Run the affected instructions in order, including setup and cleanup. Compare the observed results with the examples. Keep credentials and temporary files outside the checkout.
3. For public Rust changes, inspect the generated item pages and run the examples. For a library README, check the copy in the [packaged crate](docs/how-to/verify-and-rollback.md#packaging-changes).

Before requesting review, run the workspace gate. On Nix hosts, also run the flake checks.

```sh
cargo xtask gate
nix flake check
```

In the pull request, describe the reader or user impact. List the checks you ran, their outcomes, and any untested environments. Report skipped checks separately.

## Branch and Commit Conventions

Name branches `<type>/<kebab-case-slug>`. Use `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `build`, or `chore`.

Write commit subjects in the form `<type>(<scope>): <summary>`. Use the imperative mood, lowercase letters, at most 72 characters, and no trailing period. Valid scopes are `carozo`, `crypto`, `tls`, `server`, `testkit`, `xtask`, `ci`, `docs`, `agents`, `deps`, `nix`, and `examples`. Mark breaking changes with `!` before the colon and a `BREAKING CHANGE:` footer.

Use a clean merge or squash commit on `main`. Keep local harness files out of the repository. See the [workspace rules](AGENTS.md) for the full contribution requirements.
