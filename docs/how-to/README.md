# Persica How-To Guides

These task-oriented guides provide step-by-step procedures for deploying, securing, operating, and verifying `persica`. Each guide covers prerequisites, exact commands, verification checks, and rollback steps.

## Deployment and Core Infrastructure

Use these guides to provision keys, enable TLS 1.3, and run `persica` with durable storage:

- [Managing Signing Keys, Automatic HTTPS, and Credentials](manage-keys-and-tls.md): Scaffold a non-fixture deployment offline, generate mode-`0600` keys and password verifiers, and configure `files`, `internal`, or `acme` TLS 1.3 transport.
- [Deploying with PostgreSQL Persistence](deploy-with-postgresql.md): Store runtime grants, sessions, and audit logs in PostgreSQL 18 with embedded migrations and loopback transport guards.
- [Deploying on Kubernetes at Cloud Scale](deploy-on-kubernetes.md): Run stateless replicas with hardened Kustomize manifests, a PostgreSQL 18 mutual TLS sidecar, `cert-manager` P-384 renewal, declarative reconciliation, and OTLP trace export.
- [Backing Up and Restoring PostgreSQL State](backup-and-restore.md): Take logical PostgreSQL backups, restore state into a clean target database, and confirm that active grants survive.

## Day-2 Operations and Protection

Use these guides to administer live instances, rotate keys, revoke tokens, and tune abuse controls:

- [Operate the Administrative API and Prometheus Metrics](operate-admin-api-and-metrics.md): Enable the isolated `[admin]` listener, manage clients and principals over REST or unary gRPC, query audit logs, and scrape Prometheus metrics.
- [Rotating Signing Keys Without Downtime](rotate-signing-keys.md): Pre-publish classical or `ML-DSA` replacement keys, promote active keys live via `SIGHUP` or the admin API, honor retention windows, and roll back safely.
- [Revoke and Introspect Tokens](revoke-and-introspect-tokens.md): Provision confidential client verifiers, rotate refresh tokens, revoke active grants, introspect token state, and verify revocation latency guarantees.
- [Configure Lockout Policy and Per-Peer Rate Limits](configure-lockout-and-rate-limits.md): Tune sign-in lockout thresholds and per-peer HTTP rate limits, clear active lockouts, and roll back policy changes.

## MFA, Services, Workloads, and AI Agents

Use these guides to configure phishing-resistant human sign-in, backend service authentication, workload federation, and MCP agent authorization:

- [Configuring WebAuthn Passkeys and TOTP Multi-Factor Authentication](configure-passkeys-and-totp.md): Enable resident passkeys, RFC 6238 TOTP codes, and single-use recovery codes, verify assurance claims, and reset lost factors.
- [Configuring Service Accounts, Pushed Authorization Requests, and DPoP](configure-services-par-and-dpop.md): Provision confidential clients with `private_key_jwt`, require pushed authorization requests, and enforce DPoP sender-constrained access tokens.
- [Federating Cloud Workloads and Governing Non-Human Identities](federate-cloud-workloads.md): Configure external trusted issuers, dedicated mutual TLS and SPIFFE trust bundles, delegation-only token exchange, per-client quotas, and instant workload suspension.
- [Integrate SPIRE Workload Identities](integrate-spire.md): Connect SPIRE X.509-SVID live-reloading mutual TLS or JWT-SVID federation to `persica` OAuth 2.1 token brokering.
- [Authorizing MCP Clients and Enterprise Agents](authorize-mcp-agents.md): Enable Client ID Metadata Documents (CIMD), configure RFC 9396 `authorization_details`, enforce RFC 9470 step-up authentication, and configure two-leg ID-JAG federation.

## Builds, Verification Gates, and Release Checks

Use this guide to run local quality gates, runtime evidence suites, and safe rollbacks:

- [Verifying Builds, Running Gates, and Rolling Back](verify-and-rollback.md): Enter the Nix shell, run `cargo xtask` gates and hermetic flake checks, audit dependencies, stop `persica` cleanly, and reverse binary or configuration changes.
