# persica-testkit

Use this crate to test a storage adapter or exercise a running Persica server. It contains test fixtures and shared assertions. The [server tests](../persica-server/tests/) supply the implementations and start the processes.

## Test a Port Implementation

For a new adapter, run the matching [port conformance suite](src/conformance/mod.rs) against it. Follow the [file and memory adapter tests](../persica-server/tests/conformance.rs). Run async checks on a multithreaded Tokio runtime so that concurrent operations can make progress.

From the repository root in the [development shell](../../CONTRIBUTING.md#development-environment), run the local adapter checks.

```sh
cargo nextest run --locked -p persica-server --test conformance
```

For a PostgreSQL adapter, run `cargo xtask verify-postgres`. It creates a private PostgreSQL cluster and runs the [database conformance tests](../persica-server/tests/postgres_conformance.rs) that the workspace gate skips.

## Test a Protocol Flow

To exercise sign-in, discovery, or token issuance, run the [protocol tests](../persica-server/tests/e2e_protocols.rs). They start the binary on loopback ports and call the [shared suites](src/suites/mod.rs).

```sh
cargo nextest run --locked -p persica-server --test e2e_protocols
```

For a worked example, follow the [service token suite](src/suites/services_dpop.rs) into [the API proof check](src/suites/services_dpop/resource.rs). The example uses an issued access token to exercise the [DPoP verification steps](../../docs/how-to/verify-dpop-requests.md).

Keep assertions that apply to multiple configurations in a shared suite. Put process setup and configuration choices in the calling test. See the [verification guide](../../docs/how-to/verify-and-rollback.md#selecting-the-checks-to-repeat) for other checks.
