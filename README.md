# Persica

Persica is a self-hosted identity provider written in Rust. One binary handles OpenID Connect sign-in, OAuth access tokens, and headless administration.

**0.1.0 is for evaluation only.** Persica has no independent security audit or OpenID certification. Review the [security policy](SECURITY.md) and [measured performance limits](docs/reference/benchmarks.md).

## Sign In Locally

On a Linux desktop or Apple silicon Mac with Nix flakes enabled, run each command separately from the repository root. Wait for the shell prompt after the first command.

```sh
nix develop .#browser
cargo xtask browser
```

In the temporary Firefox window, select **Start the flow**. Sign in with the test account on the page and approve access. Look for **Verified** and the subject `demo`. Press `Ctrl+C` in the terminal to stop.

[Follow the walkthrough](docs/tutorials/first-sign-in.md) or [check discovery without a browser](docs/tutorials/local-quickstart.md).

## Check the Fit

- **Web apps** use authorization codes and PKCE with `S256`. Clients must support HTTP/2 over TLS 1.3. Persica does not sign `RS256` ID tokens. [Check compatibility](docs/reference/conformance-profile.md) or [connect an app](docs/how-to/connect-a-web-app.md).
- **Services** can [request tokens with a signed assertion](docs/how-to/configure-services-par-and-dpop.md) or [exchange a workload identity](docs/how-to/federate-cloud-workloads.md).
- **Operators** manage one issuer per process through the CLI, declarative configuration, or [REST and gRPC](docs/how-to/operate-admin-api-and-metrics.md). Replicas share [PostgreSQL 18](docs/how-to/deploy-with-postgresql.md) and coordinate [live key rotation](docs/how-to/rotate-signing-keys.md).

## Explore the Project

[Browse the documentation](docs/README.md) or [trace a request through the server](crates/persica-server/README.md). To embed the protocol in Rust, use [`carozo`](crates/carozo/README.md). For signing and verification, see [`carozo-crypto`](crates/carozo-crypto/README.md).

[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Apache 2.0 license](LICENSE) · [Third-party notices](docs/assets/NOTICE.txt)
