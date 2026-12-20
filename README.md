# Persica

Persica is a self-hosted identity provider written in Rust. People can sign in once and use several applications. Services and scheduled jobs can call your APIs under their own identities.

One binary handles OpenID Connect sign-in and OAuth access tokens. You can [review application registrations in Git](docs/reference/configuration.md#declarative-reconciliation), apply them during deployment, and [rotate signing keys](docs/how-to/rotate-signing-keys.md) while your replicas keep serving requests.

**0.1.0 is for evaluation only.** Persica has no independent security audit or OpenID certification. Review the [security policy](SECURITY.md) and [measured performance limits](docs/reference/benchmarks.md).

## Sign In Locally

On a Linux desktop or Apple silicon Mac with Nix flakes enabled, open the browser shell from the repository root.

```sh
nix develop .#browser
```

At the new prompt, start Persica and the sample application.

```sh
cargo xtask browser
```

In the temporary Firefox window, select **Start the flow**. Sign in with the test account on the page and approve access. Look for **Verified** and the subject `demo`. Press `Ctrl+C` in the terminal to stop.

[Follow the walkthrough](docs/tutorials/first-sign-in.md) or [check discovery without a browser](docs/tutorials/local-quickstart.md).

## Check the Fit

- **Web apps** use authorization codes and PKCE with `S256`. Clients must support HTTP/2 over TLS 1.3. Persica does not sign `RS256` ID tokens. [Check compatibility](docs/reference/conformance-profile.md) or [connect an app](docs/how-to/connect-a-web-app.md).
- **Services** can [request tokens with a signed assertion](docs/how-to/configure-services-par-and-dpop.md) or [exchange a workload identity](docs/how-to/federate-cloud-workloads.md).
- **Operators** manage one issuer per process through the CLI, declarative configuration, or [REST and gRPC](docs/how-to/operate-admin-api-and-metrics.md). Replicas of the same issuer share a [PostgreSQL 18 database](docs/how-to/deploy-with-postgresql.md).

## Explore the Project

[Browse the documentation](docs/README.md) or [trace a request through the server](crates/persica-server/README.md). To embed the protocol in Rust, use [`carozo`](crates/carozo/README.md). For signing and verification, see [`carozo-crypto`](crates/carozo-crypto/README.md).

See [what changed](CHANGELOG.md) and [how to contribute](CONTRIBUTING.md). Persica uses the [Apache License 2.0](LICENSE). See the [third-party notices](docs/assets/NOTICE.txt).
