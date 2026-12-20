# Local Tutorials

Choose a starting point for your evaluation.

- [Sign in to a local application](first-sign-in.md) with a demo account. Approve access and see the identity that the application verifies in Firefox.
- [Inspect a local issuer](local-quickstart.md) from two terminals. Check readiness and find the endpoints and public key a client uses.
- [Prepare a local PostgreSQL database](local-postgresql.md) with separate logins for migrations and application traffic. Use it to [run two replicas](../how-to/deploy-with-postgresql.md).

The sign-in and discovery exercises use an in-memory server on port `8080`. Stop it before you start another server. The PostgreSQL exercise keeps its data on disk until you remove it.

To use your own application, [register a web client](../how-to/connect-a-web-app.md).
