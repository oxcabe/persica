# Persica

Persica is a self-hosted identity provider written in Rust. One binary signs users into web applications and issues access tokens to services and workloads. Manage it from the command line, with declarative configuration, or through a separate REST and gRPC API.

**Use 0.1.0 for evaluation only.** Persica has yet to undergo an independent security audit or obtain OpenID certification. [Review the security policy](SECURITY.md) and [measured performance limits](docs/reference/benchmarks.md) before planning a deployment.

## Try a Sign-In

From a checkout on a computer with a desktop and Nix flakes enabled, enter the browser shell. Run the second command at the new prompt.

```sh
nix develop .#browser
cargo xtask browser
```

In the temporary Firefox window, select **Start the flow**. Use the demo credentials on the page and approve access. The sample app checks the signed ID token and shows **Verified** and the subject `demo`. Press `Ctrl+C` in the terminal to stop.

[Follow the walkthrough](docs/tutorials/first-sign-in.md) or [check discovery without a browser](docs/tutorials/local-quickstart.md).

## Check the Fit

- **Applications** use the OpenID Connect authorization code flow with PKCE and `S256`. The server requires HTTP/2 over TLS 1.3. Clients that require `RS256` ID tokens cannot sign in. [Check client compatibility](docs/reference/conformance-profile.md) or [connect a web app](docs/how-to/connect-a-web-app.md).
- **Services** can [request tokens with a signed assertion](docs/how-to/configure-services-par-and-dpop.md) or [exchange a workload identity](docs/how-to/federate-cloud-workloads.md).
- **Operators** run one HTTPS issuer per process. Use memory for a local trial or [PostgreSQL 18](docs/how-to/deploy-with-postgresql.md) to share state and [rotate signing keys across replicas](docs/how-to/rotate-signing-keys.md). The browser interface is for sign-in and consent. [Administration is headless](docs/how-to/operate-admin-api-and-metrics.md).

## Explore the Project

[Browse the documentation](docs/README.md) or [trace a request through the server](crates/persica-server/README.md). To embed the protocol in a Rust application, start with [`carozo`](crates/carozo/README.md). For the underlying cryptographic operations, see [`carozo-crypto`](crates/carozo-crypto/README.md).

[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Apache 2.0 license](LICENSE) · [Third-party notices](docs/assets/NOTICE.txt)
