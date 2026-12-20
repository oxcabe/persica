# Persica How-To Guides

If you have yet to run Persica, [try a local sign-in](../tutorials/first-sign-in.md). Use these guides when you have a specific task.

## Applications and Sign-In

Choose the guide that matches how a user or service gets access.

- [Connect a server-side web application](connect-a-web-app.md)
- [Configure passkeys and one-time passwords](configure-passkeys-and-totp.md)
- [Request a service token](configure-services-par-and-dpop.md)
- [Push an authorization request](push-authorization-requests.md)
- [Verify a proof-bound request at an API](verify-dpop-requests.md)
- [Check or revoke a token](revoke-and-introspect-tokens.md)

## Workloads and Delegation

Choose the source of the workload identity or the delegated access.

- [Exchange a cloud workload identity](federate-cloud-workloads.md)
- [Use SPIRE with mutual TLS](integrate-spire.md)
- [Authorize an MCP agent](authorize-mcp-agents.md)

## Deployment and Recovery

Use an isolated environment to rehearse startup, migration, and recovery.

- [Generate keys, configure HTTPS, and start with Compose](manage-keys-and-tls.md)
- [Run Persica with PostgreSQL](deploy-with-postgresql.md)
- [Deploy replicas on Kubernetes](deploy-on-kubernetes.md)
- [Back up and restore PostgreSQL](backup-and-restore.md)
- [Verify a build or roll back a deployment](verify-and-rollback.md)

## Administration and Monitoring

Use the separate administrative listener to manage a running deployment.

- [Manage clients, read audit events, and collect metrics](operate-admin-api-and-metrics.md)
- [Rotate signing keys across replicas](rotate-signing-keys.md)
- [Set lockout and rate limits](configure-lockout-and-rate-limits.md)
- [Diagnose a failure](../reference/failure-analysis.md)
