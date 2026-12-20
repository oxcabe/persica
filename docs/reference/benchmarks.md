# Performance Benchmarks and Load-Test Results

Two of three consecutive reference runs met every [numeric performance target](../architecture/architecture.md#quality-requirements-and-performance-targets). PostgreSQL refresh rotation took 43.606 ms at p99 in the third run. The limit is 15 ms. All three runs completed the requested traffic without request errors or missing audit events.

## Reproducing the Measurements

Run the following command on an idle host with the [verification tools](../how-to/verify-and-rollback.md#entering-the-development-environment).

```sh
cargo xtask load --enforce-targets
```

The [load runner](../../crates/xtask/src/load.rs) builds the server and [benchmark](../../crates/persica-testkit/src/bin/load-test.rs) in release mode with the committed lockfile. It starts PostgreSQL 18 on a private Unix socket, migrates an empty database, and runs both storage modes. The client connects over loopback with TLS 1.3 and HTTP/2. A missed target causes a nonzero exit even when every request succeeds.

The measurements below are from 20 December 2026 on an Apple M3 Pro with 11 CPU cores and 18 GiB of RAM, running `aarch64-darwin`, Rust 1.94.1, and PostgreSQL 18.7. Each column represents one complete run. The workloads are short, local checks. Repeat them with the intended hardware, database storage, and operating system before sizing a deployment.

## Request Latency

Each cell gives p50, p95, and p99 in milliseconds. The client measures each HTTP exchange, including a nonce challenge retry when required. It computes nearest-rank percentiles from the complete set of requested operations. It excludes connection setup, initial credential acquisition, and pacing delays.

| Workload | Requests per run | Run 1 | Run 2 | Run 3 |
| --- | ---: | --- | --- | --- |
| In-memory ES256 refresh rotation | 3,000 | 0.420 / 0.751 / 0.914 | 0.470 / 0.780 / 0.942 | 0.469 / 0.746 / 0.914 |
| PostgreSQL refresh rotation | 750 | 2.004 / 3.057 / 3.586 | 2.006 / 3.024 / 3.404 | 2.089 / 3.853 / **43.606** |
| PostgreSQL pushed authorization with `private_key_jwt` and DPoP | 750 | 2.104 / 3.076 / 3.524 | 1.920 / 2.948 / 3.582 | 2.102 / 3.068 / 3.952 |
| PostgreSQL client credentials with DPoP | 750 | 1.761 / 3.702 / 5.193 | 1.948 / 3.376 / 3.964 | 1.945 / 3.351 / 3.896 |

Each workload runs for a scheduled three seconds over 16 persistent connections. The recorded rates rounded to 1,000 requests per second in memory and 250 per second with PostgreSQL. The runner follows audit cursors and checks the event, client, sequence, and count for all 2,250 PostgreSQL operations. The audit sink error counter stayed at zero. The timing includes audit work and excludes the subsequent audit queries.

## Startup, Memory, and Cached Responses

| Measurement | Run 1 | Run 2 | Run 3 |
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
| ES256 verifications per second on one thread | 5,976 | 5,929 | 5,916 |
| Ed25519 verifications per second on one thread | 35,551 | 35,459 | 35,347 |

Startup timing begins before spawning the server and ends with the first successful readiness response. Every measured launch must meet the startup target. The runner reads resident set size (RSS) from `ps` on macOS and `/proc/<pid>/smaps_rollup` on Linux. It measures the increase on a fresh process with 1,000 open connections. The release checks convert the readings to decimal MB and KB before comparing them to the limits. The idle limit applies only to idle RSS.

The JWKS run warms eight connections, sends 20,000 requests, and checks each response against the original key set. The server mean uses the change in the public histogram sum and count across just those requests. The client p99 includes the network round trip. A separate rate-limit run admitted 120 requests and limited 1,480 in each run.

## Local Workload Controls

For a custom run, use `cargo xtask load`. Set `LOAD_TOKEN_RPS` and `LOAD_TOKEN_SECS` for in-memory refresh rotation, `LOAD_PG_RPS` and `LOAD_PG_SECS` for the PostgreSQL workloads, `LOAD_JWKS_REQS` for JWKS requests, and `LOAD_IDLE_CONNECTIONS` for the connection count. Use `--skip-postgres` or `LOAD_SKIP_POSTGRES=1` for an in-memory run.

Custom runs check response integrity and the in-memory baseline. They report PostgreSQL latency without enforcing its limits. Both `--enforce-targets` and `cargo xtask verify-all` use the standard workload regardless of these variables.
