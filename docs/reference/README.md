# Persica Technical Reference

These reference pages hold neutral, present-truth specifications, lookup tables, verified measurements, and supply-chain records for `persica` and `carozo`.

## Server and API Lookups

Consult these pages when you need exact CLI syntax, TOML fields, HTTP routes, or response rules:

- [Server Configuration and Startup Reference](configuration.md): Command-line invocations, structured JSON startup logs, TOML schema fields, entropy controls, and startup refusal tables.
- [HTTP Endpoints and Runtime Bounds Reference](http-endpoints.md): Public, mutual TLS, administrative, and probe routes, headers, cookies, CORS rules, Prometheus metric families, and resource bounds.

## Reliability and Performance

Consult these pages when planning capacity, service-level objectives, and incident response:

- [Operational Failure Analysis](failure-analysis.md): Test-backed blast radius, detection signals, and recovery procedures for store loss, key loss, and clock skew.
- [Performance Benchmarks and Load-Test Results](benchmarks.md): Workstation baseline, release-mode load-test methodology, and verified latency, throughput, memory, and startup measurements.

## Standards, Conformance, and Supply Chain

Consult these pages when auditing protocol compliance, conformance test coverage, or workspace dependencies:

- [Protocol and Cryptographic Specifications Reference](specifications.md): Traceability table mapping implemented OAuth 2.1, OpenID Connect, JOSE, WebAuthn, post-quantum, workload, and MCP rules to normative upstream specifications.
- [OpenID Connect Conformance Profile and Traceability Matrix](conformance-profile.md): Mapping from OpenID Foundation conformance modules to automated Rust checks and excluded profile options.
- [Workspace Dependency Budget and Policy Reference](dependencies.md): Pinned Rust toolchain, crate publishability rules, direct dependency budget, rejected crates, core allowlist gate, and release audit policy.
