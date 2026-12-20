# 0001 Enforce Pure Protocol Core and Dependency Budget

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `carozo`, `carozo-crypto`, `xtask`

## Decision Context

An OAuth 2.1 and OpenID Connect authorization server carries a dense cryptographic and protocol attack surface. Coupling protocol decisions to an async runtime, network client, database driver, operating-system clock, or ambient entropy source prevents deterministic testing and widens the trusted computing base. Transitive C libraries, assembly shims, regular-expression engines, or unverified crates can introduce memory-safety defects, catastrophic backtracking, or supply-chain regressions across build targets.

## Chosen Decision

The workspace isolates all protocol state transitions, JOSE codecs, and domain types in `carozo`, and all pure-Rust cryptographic primitives in `carozo-crypto`, with zero IO, zero logging, and zero entropy dependencies. Both crates accept time as an explicit millisecond `Timestamp` converted through a single `NumericDate` helper, receive randomness through a synchronous `RandomSource` port wrapped in `Entropy` (backed by `SystemRandomSource` in `persica-server`, with an explicit opt-in required for a deterministic test counter), and return `#[must_use]` `Decision<T>` values separating closed protocol `Outcome<T>` from unserializable internal `Fault` and paired `AuditTrail` events.

All six workspace crates enforce `#![forbid(unsafe_code)]`, Rust Edition 2024 with MSRV `1.94` (`1.94.1` pinned in `rust-toolchain.toml` and `flake.nix`), `Apache-2.0` licensing, and bounded linear byte, CBOR, and COSE decoders without `regex`. The fail-closed `cargo xtask gate-deps` gate evaluates `cargo tree --target all` internally to verify the exact transitive dependency set of `carozo` against [core-deps.allow](../../crates/xtask/core-deps.allow) and documents every direct crate in [Dependencies Reference](../reference/dependencies.md).

## Considered Alternatives

- **Direct `SystemTime::now()` and `getrandom` calls inside `carozo`:** Reading wall clocks and ambient entropy inside protocol code removes explicit parameters, but this approach breaks deterministic replay testing and hides side effects behind pure signatures.
- **Unifying protocol errors and internal failures with `anyhow`:** Using a single dynamic error channel simplifies call sites, but this design risks mapping storage or cryptographic faults into OAuth `200` or `400` responses instead of failing closed with `500` or `503`.
- **Host-only dependency auditing:** Checking `cargo tree` only for the local target misses platform-conditional crates such as `windows-sys` or OS-specific entropy pulls; evaluating `--target all` catches every cross-target drift.
- **Regular-expression or C-backed parsers:** Offloading parsing to `regex` or native C libraries reduces handwritten parser code, but these crates violate the `#![forbid(unsafe_code)]` floor and reintroduce backtracking or foreign memory-safety risks.

## Expected Consequences

Protocol tests execute deterministically in milliseconds with zero network or filesystem setup, and any accidental IO, async runtime, or entropy dependency in `carozo` fails compilation or `cargo xtask gate-deps` immediately. Contributors must thread `Timestamp`, `Entropy`, and driven ports explicitly through every core use case, maintain handwritten bounded parsers, and update [core-deps.allow](../../crates/xtask/core-deps.allow) and [Dependencies Reference](../reference/dependencies.md) whenever a reviewed dependency changes. Raising the MSRV or adding C, assembly, or `regex` crates to default builds is closed without a superseding record.
