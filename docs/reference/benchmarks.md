# Performance Benchmarks and Load-Test Results

This reference records the reproducible release-mode load-test methodology, workstation hardware specifications, and observed performance results against every target declared in [System Architecture](../architecture/architecture.md). Every measurement executes against the compiled release binary (`cargo build --release --locked`) with zero C or assembly dependencies in the default build and zero external load-testing tools.

## Measurement Environment and Method

All results below reflect local measurements collected on 5 December 2026 using `cargo xtask load` (`crates/persica-testkit/src/bin/load-test.rs`, also exposed as `nix run .#check-load`):

- **Host hardware:** `aarch64-darwin` (`Apple M3 Pro`, 11 CPU cores, 18 GiB RAM).
- **Toolchain and services:** Rust `1.94.1` (Edition 2024, release profile, `--locked`), PostgreSQL `18.7`, `otelcol 0.155.0`, and `prometheus 3.16.0`.
- **Transport:** Pure-Rust TLS 1.3 (`rustls` and `persica-tls`) with RFC 10024 hybrid key exchange and ALPN `h2` over loopback TCP (`127.0.0.1`).
- **Commands:**

```sh
cargo xtask load
nix run .#check-load
```

The runner executes both an in-memory suite and a live PostgreSQL 18 suite sequentially:

1. **Isolated cryptographic verification:** Runs single-threaded pure-Rust `Es256PublicKey::verify` (2,000 iterations) and `Ed25519PublicKey::verify` (10,000 iterations) with zero IO.
2. **Cold startup to ready:** Runs three fresh launches of `target/release/persica serve`, timing from `Command::spawn()` until the first HTTP `200` on `GET /readyz` over TLS 1.3 and HTTP/2.
3. **Resident memory at rest:** Measures process RSS (`ps -o rss= -p <pid>`) immediately after `/readyz` returns `200` on an idle release process.
4. **Warm-cache `GET /oauth2/jwks` at 10,000 req/s:** Paces 20,000 requests across 8 persistent HTTP/2 connections (`0` errors). The runner reports server-side mean handler latency from `persica_http_request_duration_seconds` on `/metrics` and client-observed loopback TLS 1.3 and HTTP/2 round-trip percentiles.
5. **In-memory token issuance (`POST /oauth2/token`, ES256) at 1,000 req/s:** Pre-seeds 16 independent OAuth 2.1 refresh-token families through `/oauth2/authorize`, then paces 1,000 req/s across 16 persistent HTTP/2 connections executing atomic `Grants::rotate` transitions, ES256 `at+jwt` signings, and audit emissions (`0` errors).
6. **Resident memory per idle keep-alive connection:** Compares baseline idle RSS against loaded RSS with 1,000 simultaneously open TLS 1.3 and HTTP/2 connections, each verified with one `GET /healthz`.
7. **Multi-threaded `RateLimiter` contention:** Drives 1,600 concurrent requests across worker tasks while rotating untrusted `X-Forwarded-For` headers to verify lock contention latency and socket-IP keying.
8. **Live PostgreSQL 18 release suite:** Starts a fresh PostgreSQL `18.7` cluster, runs `persica migrate`, and measures cold startup, idle RSS, sustained `POST /oauth2/token` refresh rotation, `POST /oauth2/par` with `private_key_jwt` and DPoP, `POST /oauth2/token` `client_credentials` with DPoP, loaded RSS, and `/admin/v1/audit` plus `persica_audit_sink_errors_total` integrity.

## In-Memory Release Results

Every target in [System Architecture](../architecture/architecture.md) passes on the reference workstation without weakening any security invariant:

| Measurement | Architecture target | Measured result | Margin and notes |
| --- | --- | --- | --- |
| Token issuance latency, p50 | Under 3 ms | `0.833 ms` (`999 req/s`, `0` errors) | 3.6x under budget over real TLS 1.3 (`persica-tls`) and HTTP/2 with `Grants::rotate` and ES256 signing |
| Token issuance latency, p99 | Under 15 ms | `1.310 ms` (`p95 = 1.188 ms`) | 11.5x under budget under the same 1,000 req/s load |
| ES256 verification | Over 1,000 ops/s per core | `6,164 ops/s` (`162.24 µs` mean) | 6.2x headroom in pure-Rust `p256` 0.14.0 without `std` |
| Ed25519 verification | Over 5,000 ops/s per core | `36,730 ops/s` (`27.23 µs` mean) | 7.3x headroom in pure-Rust `ed25519-dalek` 3.0.0 |
| Argon2id verification | Bounded concurrency and memory | `11.557 ms` p50, `19.14 MiB` at OWASP floor | 4-permit blocking pool (`76.56` to `256` MiB peak, `0` idle) |
| Decision audit overhead | Negligible relative to crypto | `0.167 µs` p50 for three-event `Decision` | Over 900x smaller than one ES256 signature |
| JWKS response latency, cache hit | Under 100 µs | `1.11 µs` server handler mean at `9,954 req/s` (`0` errors) | 90x under budget inside server; client-observed loopback TLS 1.3 and HTTP/2 RTT is `308 µs` p50, `636 µs` p95, `933 µs` p99 |
| Resident memory at rest | Under 50 MB | `11.72 MB` (`12,000 KiB`) | 4.3x under budget on release binary |
| Resident memory per idle connection | Under 64 KB | `50.51 KiB` per connection at `1,000` open connections | 21.1% under budget (`11,920 KiB` baseline to `62,432 KiB`) |
| Startup to ready | Under 500 ms | `9.07 ms` median (`30.97 ms` max across 3 cold starts) | 55.1x under budget |
| `RateLimiter` contention | Bounded latency, zero header spoofing | `66,747 req/s`, `0.193 ms` p50, `0.381 ms` p95, `0.501 ms` p99 | `1,600` requests (`120` permitted, `1,480` limited, `0` errors); rotating `X-Forwarded-For` headers ignored |

## Live PostgreSQL 18 Release Results

The durable suite runs `persica` against live PostgreSQL `18.7` over a local socket with full row-locked transactions, `ReplayStore` single-use checks, and append-only `AuditSink` writes:

| PostgreSQL 18 workload | Measured throughput and volume | Latency percentiles | Notes |
| --- | --- | --- | --- |
| Cold startup to ready (`pg_startup_to_ready`) | 1 cold start to `200` on `/readyz` | `14.38 ms` | Includes migration version verification, issuer check, and live `SELECT 1` probe |
| Resident memory at rest (`pg_rss_at_rest`) | Idle release server with `sqlx` pool | `13.66 MB` (`13,984 KiB`) | 3.7x under the 50 MB budget |
| Refresh token rotation (`pg_token_refresh_rotation`) | `250 req/s` (`736` requests, `0` errors) | `1.864 ms` p50, `3.076 ms` p95, `3.555 ms` p99 | Atomic `FOR UPDATE` row lock, ES256 signing, and `audit_event` insert per request |
| PAR with `private_key_jwt` and DPoP (`pg_par_private_key_jwt_dpop`) | `250 req/s` (`736` requests, `0` errors) | `1.773 ms` p50, `2.166 ms` p95, `3.389 ms` p99 | Verifies asymmetric assertion, DPoP proof, `replay_jti` upsert, and `par_request` insert |
| Service `client_credentials` with DPoP (`pg_client_credentials_dpop`) | `250 req/s` (`736` requests, `0` errors) | `1.829 ms` p50, `2.073 ms` p95, `3.238 ms` p99 | Verifies `private_key_jwt`, DPoP proof, `cnf.jkt` access-token signing, and `grant_token` insert |
| Audit sink integrity and loaded RSS (`pg_audit_sink_verification`) | `200` sampled records each across `refresh_token_rotated`, `par_request_pushed`, and `client_credentials_issued` | `persica_audit_sink_errors_total == 0` | Loaded RSS after all three sustained PostgreSQL workloads: `35.64 MB` (`36,496 KiB`) |

## Linux Artifact Verification and Host Transparency

The reproducible Linux release artifacts build cleanly from the committed `Cargo.lock` through `nix build .#packages.aarch64-linux.persica-oci`:

- **`aarch64-linux` release binary (`persica`):** `16 MB`
- **`aarch64-linux` OCI container image (`persica-oci`):** `22 MB`

The live latency, throughput, and RSS tables above reflect measurements on `aarch64-darwin` (`Apple M3 Pro`, PostgreSQL `18.7`). Running `cargo xtask load` or `nix run .#check-load` on a Linux host reproduces the identical in-memory and PostgreSQL 18 benchmark suite directly on that target platform.

## Operational Notes and Caveats

- **Client RTT versus server handler time on `/oauth2/jwks`:** At `9,954 req/s` over TLS 1.3 (`persica-tls`), server handler execution (`Arc<PublishedMetadata>` byte clone) averages `1.11 µs`. Client-observed round-trip time (`308 µs` p50) reflects pure-Rust TLS 1.3 AEAD encryption and decryption on both sides plus loopback TCP kernel scheduling.
- **File descriptor limits for high idle-connection counts:** Default shell soft limits on macOS (`ulimit -Sn = 256`) restrict single-process socket creation. Raising `ulimit -n` and setting `server.max_connections` (up to `16,384`) scales idle keep-alive connections linearly at approximately `50.5 KiB` per TLS 1.3 and HTTP/2 connection.
- **PostgreSQL transaction overhead:** Moving from in-memory adapters to live PostgreSQL `18.7` adds approximately `1.0 ms` at p50 (`0.833 ms` to `1.864 ms`) and keeps p99 under `3.6 ms` across refresh rotation, `private_key_jwt` plus DPoP PAR, and DPoP-bound `client_credentials` issuance while recording every audit event durably.
