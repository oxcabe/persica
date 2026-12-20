# 0005 Support Closed TLS Modes Live Reload and Pure-Rust ACME

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `persica-server`, `persica-tls`

## Decision Context

Production deployments obtain TLS certificates through distinct operational paths: externally mounted files managed by secret engines or `cert-manager`, private CAs in local or air-gapped environments, or automated public ACME issuance. Restarting the server to rotate expiring leaf certificates disrupts active HTTP/2 connections, while relying on external ACME daemons or permissive key-file modes complicates single-binary operation and high-availability renewal coordination.

## Chosen Decision

`persica-server` models server TLS provisioning through a closed three-way `tls.mode` enum (`files`, `internal`, and `acme`) behind a live `CertResolver` that swaps active `CertifiedKey` snapshots atomically without dropping listeners. In `files` mode, the server verifies that private key files enforce mode `0600` or `0400` before loading and reloads updated certificates atomically on `SIGHUP`, `POST /admin/v1/tls/reload` (or gRPC `ReloadTlsCertificate`), and periodic `reload_interval_seconds` file-modification polling.

In `internal` mode, `persica-server` mints a local CA and leaf certificate chain in pure Rust using `x509-cert`, `p256`, and `p384` for local development and closed environments. In `acme` mode, the server implements pure-Rust RFC 8555 ACME over HTTP/2 with RFC 8737 `TLS-ALPN-01` challenge responses intercepted through `LazyConfigAcceptor` and RFC 9773 ACME Renewal Information (ARI) scheduling; multi-replica clusters persist ACME account keys, pending orders, and issued certificates encrypted with AES-256-GCM and HKDF-SHA256 inside PostgreSQL (`0009_acme_tls.sql`).

## Considered Alternatives

- **Restart-only certificate rotation:** Requiring a process restart for every TLS rotation simplifies configuration handling, but short-lived certificates then cause periodic connection resets across active OAuth sessions.
- **External ACME sidecars only (`certbot` or `cert-manager`):** Delegating ACME strictly to external tooling keeps ACME protocol logic out of `persica-server`, but this setup forces standalone operators to manage additional privileged agents and file synchronization.
- **Supporting `HTTP-01` on port 80:** Serving cleartext `HTTP-01` challenges simplifies ACME validation on some hosts, but opening a cleartext HTTP/1.1 listener violates the TLS 1.3-only transport boundary; `TLS-ALPN-01` operates entirely over the existing TLS port.
- **Unencrypted ACME state in PostgreSQL:** Storing ACME private keys in plaintext rows simplifies persistence, but a database read compromise would expose the TLS leaf and account private keys; envelope encryption with AES-256-GCM and HKDF-SHA256 protects stored material at rest.

## Expected Consequences

Operators choose one explicit, statically validated TLS lifecycle mode per deployment and rotate certificates live with zero downtime across single-node and multi-replica clusters. The `persica-server` binary owns and tests its ACME state machine, `TLS-ALPN-01` responder, and ARI renewal scheduler directly, and operators running `acme` mode must supply an encryption key for PostgreSQL state and allow inbound TLS reachability for `TLS-ALPN-01`. Cleartext `HTTP-01` listeners and silent fallback between TLS modes remain closed.
