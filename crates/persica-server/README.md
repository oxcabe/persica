# persica-server

This crate builds the `persica` binary. To try the server, [check discovery locally](../../docs/tutorials/local-quickstart.md). To change how the server handles a request, start with the path below.

## Follow a Token Request

1. [The binary](src/main.rs) reads the command and [configuration](src/config/mod.rs). The [composition module](src/composition.rs) connects the selected storage, keys, and other adapters to the protocol core.
2. [The server](src/server.rs) accepts connections. [Public routes](src/router.rs) and [administrative routes](src/admin_router.rs) use separate listeners.
3. [The token handler](src/token.rs) supplies the capabilities for `carozo::exchange`. An internal `Fault` takes the error path. For a decision, the handler passes the audit trail to [diagnostics](src/diagnostics.rs) before interpreting the outcome.
4. The handler translates the result to HTTP. Only `TokenOutcome::Issued` carries a token response. A nonce challenge and a rate limit also reach this handler as `Outcome::Granted` values.

Keep protocol decisions in [Carozo](../carozo/README.md). Place I/O in the adapter that owns it. For example, [publication across replicas](src/service/publication.rs) depends on the local files and the shared store.

## Check a Change

From the repository root in the [development shell](../../CONTRIBUTING.md#development-environment), run the token handler tests.

```sh
cargo nextest run --locked -p persica-server --test token
```

For changes that cross a protocol or storage boundary, [choose a shared suite](../persica-testkit/README.md) as well.
