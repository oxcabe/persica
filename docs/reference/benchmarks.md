# Performance Benchmarks and Load-Test Results

**Two of three runs on each platform met every [numeric target](../architecture/architecture.md#quality-requirements-and-performance-targets).** Two workloads exceeded 15 ms at the 99th percentile (p99).

- [PostgreSQL refresh rotation](#postgresql-refresh-rotation) reached **43.606 ms** on macOS.
- [Client credentials](#client-credentials) reached **80.378 ms** in a Linux virtual machine.

All six runs completed the requested traffic without request errors or missing audit events. The measurements do not establish the cause of the two latency spikes. Repeat these short local checks on the intended hardware before estimating capacity.

## Reproducing the Measurements

Run the following command on an idle host with the [verification tools](../how-to/verify-and-rollback.md#entering-the-development-environment).

```sh
cargo xtask load --enforce-targets
```

The [load runner](../../crates/xtask/src/load.rs) builds the server and [benchmark](../../crates/persica-testkit/src/bin/load-test.rs) in release mode with the committed lockfile. It starts PostgreSQL 18 on a private Unix socket, migrates an empty database, and runs both storage modes. The client connects over loopback with TLS 1.3 and HTTP/2. A missed target causes a nonzero exit even when every request succeeds.

### Test Environments

The two sets of runs share an Apple M3 Pro host with 11 CPU cores and 18 GiB of RAM.

- **macOS.** The measurements from 20 December 2026 used `aarch64-darwin`, Rust 1.94.1, and PostgreSQL 18.7.
- **Linux ARM64.** The Rancher Desktop virtual machine ran Linux 6.18.60 with two virtual CPUs and 4.8 GiB of RAM. The server and load client used the release profile from the Nix flake. The benchmark ran in the container with `--enforce-targets` and a separate empty database per run on one PostgreSQL 18.7 cluster. Both `fsync` and `synchronous_commit` were on.

## Request Latency in Milliseconds

Each table gives the median (p50), 95th percentile (p95), and p99 for one workload. Bold values missed a target. Run numbers identify complete runs within a platform.

The client uses nearest-rank percentiles. Timing includes the HTTP exchange, a nonce challenge retry when necessary, and audit work. It excludes connection setup, initial credential acquisition, pacing delays, and subsequent audit queries.

Each workload runs for a scheduled three seconds over 16 persistent connections. The recorded rates rounded to 1,000 requests per second in memory and 250 per second with PostgreSQL.

### In-Memory Refresh Rotation

Each run measures 3,000 refreshes using ES256 signing.

| Run | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| macOS 1 | 0.420 | 0.751 | 0.914 |
| macOS 2 | 0.470 | 0.780 | 0.942 |
| macOS 3 | 0.469 | 0.746 | 0.914 |
| Linux 1 | 0.571 | 0.928 | 1.461 |
| Linux 2 | 0.564 | 0.856 | 1.183 |
| Linux 3 | 0.519 | 0.818 | 1.339 |

### PostgreSQL Refresh Rotation

Each run measures 750 refreshes with PostgreSQL storage.

| Run | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| macOS 1 | 2.004 | 3.057 | 3.586 |
| macOS 2 | 2.006 | 3.024 | 3.404 |
| macOS 3 | 2.089 | 3.853 | **43.606** |
| Linux 1 | 1.971 | 3.070 | 4.450 |
| Linux 2 | 1.922 | 3.097 | 4.490 |
| Linux 3 | 1.881 | 2.712 | 3.978 |

### Pushed Authorization Requests

Each run measures 750 pushed requests with PostgreSQL, `private_key_jwt`, and DPoP.

| Run | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| macOS 1 | 2.104 | 3.076 | 3.524 |
| macOS 2 | 1.920 | 2.948 | 3.582 |
| macOS 3 | 2.102 | 3.068 | 3.952 |
| Linux 1 | 1.882 | 2.736 | 4.512 |
| Linux 2 | 1.826 | 2.476 | 4.213 |
| Linux 3 | 1.856 | 2.858 | 4.104 |

### Client Credentials

Each run measures 750 token requests with PostgreSQL and DPoP.

| Run | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| macOS 1 | 1.761 | 3.702 | 5.193 |
| macOS 2 | 1.948 | 3.376 | 3.964 |
| macOS 3 | 1.945 | 3.351 | 3.896 |
| Linux 1 | 2.453 | 24.358 | **80.378** |
| Linux 2 | 2.025 | 3.045 | 5.275 |
| Linux 3 | 2.090 | 3.246 | 7.770 |

The runner follows audit cursors and checks the event, client, sequence, and count for all 2,250 PostgreSQL operations per run. Each run matched all expected events. The audit sink error counter stayed at zero.

## macOS Startup, Memory, and Cached Responses

Startup timing begins before spawning the server and ends with the first successful readiness response. Every measured launch must meet the startup target.

| Metric | Run 1 | Run 2 | Run 3 |
| --- | ---: | ---: | ---: |
| In-memory startup, median of three launches (ms) | 36.64 | 36.59 | 36.23 |
| In-memory startup, slowest launch (ms) | 61.56 | 62.60 | 56.51 |
| PostgreSQL startup after migration (ms) | 50.19 | 50.13 | 49.86 |
| In-memory idle RSS (MiB) | 24.11 | 24.16 | 24.09 |
| PostgreSQL idle RSS (MiB) | 26.28 | 26.27 | 26.31 |
| PostgreSQL RSS after the three workloads (MiB) | 48.25 | 48.16 | 48.95 |
| Additional RSS per idle connection (KiB) | 51.14 | 51.17 | 51.15 |
| In-memory JWKS handler mean (µs) | 1.59 | 1.64 | 1.64 |
| JWKS client p99 (µs) | 535 | 615 | 638 |
| JWKS requests per second | 9,998 | 9,991 | 9,997 |
| ES256 checks per second on one thread | 5,976 | 5,929 | 5,916 |
| Ed25519 checks per second on one thread | 35,551 | 35,459 | 35,347 |

The runner reads resident set size (RSS) from `ps` on macOS and `/proc/<pid>/smaps_rollup` on Linux. It measures the increase on a fresh process with 1,000 open connections. The strict check converts the readings to decimal MB and KB. The idle limit applies only to idle RSS.

The JSON Web Key Set (JWKS) run warms eight connections, sends 20,000 requests, and checks each response against the original key set. The server mean uses the change in the public histogram sum and count across those requests. The client p99 includes the network round trip. A separate rate-limit run admitted 120 requests and limited 1,480 in each run.

## Linux ARM64 Measurements

Additional RSS per idle connection ranged from 45.50 to 48.89 KiB. The server executable measured 19,650,224 bytes. The compressed OCI archive measured 24,550,849 bytes. Docker reported 164,121,150 bytes for the loaded image.

## Local Workload Controls

Run `cargo xtask load` to vary the traffic. Change one setting at a time.

- Set `LOAD_TOKEN_RPS` and `LOAD_TOKEN_SECS` for in-memory refresh rotation.
- Set `LOAD_PG_RPS` and `LOAD_PG_SECS` for the PostgreSQL workloads.
- Set `LOAD_JWKS_REQS` for JWKS requests and `LOAD_IDLE_CONNECTIONS` for open connections.
- Use `--skip-postgres` or `LOAD_SKIP_POSTGRES=1` to measure the in-memory server alone.

Custom runs check response integrity and the in-memory baseline. They report PostgreSQL latency without enforcing its limits. Both `--enforce-targets` and `cargo xtask verify-all` use the standard workload regardless of these variables.
