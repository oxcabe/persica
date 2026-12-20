# 0014 Export Bounded Zero-SDK Telemetry and Run Offline Verification Gates

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `persica-server`, `persica-testkit`, `xtask`

## Decision Context

Production authorization servers require distributed traces and Prometheus metrics without risking secret leakage, exporter backpressure stalls, or sprawling observability SDK dependency trees. Likewise, sustaining protocol compliance and security invariants across releases requires repeatable conformance, interoperability, adversarial, and documentation gates that execute cleanly in pure Rust without fragile shell scripts or embedded Python harnesses.

## Chosen Decision

`persica-server::telemetry` exports OpenTelemetry traces directly over OTLP/gRPC and OTLP/HTTP using the internal `proto_wire` encoder and `hyper` HTTP/2 client, with zero external OpenTelemetry SDK crates. Incoming W3C `traceparent` headers pass through a bounded linear parser, span handoff uses non-blocking `try_send` drop-on-full backpressure over a configurable queue (`64..=8192` spans) tracked by `persica_telemetry_dropped_spans_total`, non-loopback cleartext `http://` collector URLs are refused at startup, and span attributes come strictly from closed zero-secret enums. Prometheus `0.0.4` `/metrics` exposition renders directly with zero external metrics crates and closed-enum labels on the `[admin]` listener only.

Workspace verification runs entirely in pure Rust through `cargo xtask` and `persica-testkit`, with zero `.sh` or Python verification scripts. The offline `cargo xtask gate` command enforces formatting, Clippy, workspace nextest, doctests, offline `cargo deny`, `cargo xtask gate-deps`, and `cargo xtask docs`. `persica-testkit` drives offline OpenID Connect Basic OP and RP-initiated logout conformance suites, named adversarial corpus tests, differential `openidconnect` interoperability checks, and `#[ignore]`-gated live suites (`verify-postgres`, `verify-interop`, `verify-cloud-scale`, `load`, and `fuzz`).

## Considered Alternatives

- **Adopting `opentelemetry-sdk` and `opentelemetry-otlp`:** Official SDK crates provide broader exporter plugins, but they pull `tonic`, `reqwest`, and large async middleware graphs that violate the dependency budget and duplicate transport code.
- **Blocking request handlers when the trace queue fills:** Waiting on collector capacity preserves every span during exporter outages, but a stalled collector would then freeze live OAuth token issuance; non-blocking `try_send` with a dropped-span counter protects availability.
- **Serving `/metrics` on the public OAuth listener:** Exposing Prometheus scrapes on `[server]` simplifies scraper setup, but unauthenticated public metrics leak traffic patterns and error counters; confining `/metrics` to `[admin]` aligns telemetry with administrative access control.
- **Maintaining Bash and Python scripts in `scripts/`:** Shell and Python wrappers are quick to prototype, but they drift across macOS and Linux environments and bypass workspace compiler checks; pure-Rust `xtask` commands compile and test under the same toolchain as the server.

## Expected Consequences

Observability stays bounded in memory, CPU, cardinality, and supply-chain footprint, and every build, dependency, protocol, and documentation gate executes reproducibly via `cargo xtask` and `nix flake check`. Supporting additional OTLP signals (such as OTLP metrics or logs) requires extending `proto_wire` encoders explicitly, and operators must scrape `/metrics` through the authenticated `[admin]` listener. Shell or Python verification scripts and arbitrary high-cardinality metric labels remain closed.
