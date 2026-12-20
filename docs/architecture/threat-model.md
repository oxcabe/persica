# Threat Model

A valid signature answers only part of an authorization question.

*Who issued the token? Was it meant for this API? Does the caller still hold the required key? Has the grant changed since issuance?*

Persica, the client, the resource server, and the operator each have a role in answering those questions.

**Persica 0.1.0 is for evaluation only.** This model describes the intended protections and where they end. Read the [security policy](../../SECURITY.md) for review status and private reporting.

- **Deploying a trial?** Review [administrative access](#administrative-access), [database contents](#database-and-backups), and [outbound connections](#outbound-connections).
- **Integrating a client or API?** Check [sign-in](#browser-sign-in-and-consent), [token use](#tokens-and-replay), and [workload identity](#workload-identity-and-delegation).
- **Changing the implementation?** Trace the [trust boundaries](#trust-boundaries-and-attack-surface) and [concurrent operations](#concurrent-requests-and-retries).

## Trust Boundaries and Attack Surface

A [server process](architecture.md#system-context-and-scope) serves one issuer. It accepts requests from browsers, ordinary clients, and resource servers. Workloads with client certificates and operators use separate listeners. Each replica reads its own private files. In PostgreSQL mode, replicas share durable state and the public signing key set.

### Adversary Model

Assume a network peer can observe traffic, a browser can arrive from an untrusted site, and a client can submit arbitrary input. An authenticated client can request more authority than it has. A credential can leak. Requests can arrive concurrently at different replicas, and any response can be lost after a write commits.

The operator controls configuration, the host, the database, and the trust anchors. The deployment relies on their integrity, on a reliable clock, and on the operating system's randomness. A compromised host or database administrator falls outside the protection a protocol check can provide.

The [pure core](ports-and-adapters.md) limits which operations a use case can request. The core and the adapters run in one address space. A Rust trait restricts which methods the caller can use. It provides no process isolation.

### Network and Resource Limits

The [TLS provider](../../crates/persica-tls/src/lib.rs) requires TLS 1.3. It prefers hybrid key exchange and also accepts classical groups. The negotiated group depends on the peer. HTTP listeners require HTTP/2. With automatic certificate management, the special validation handshake ends before HTTP routing.

[Connection limits](../reference/runtime-limits.md) and request deadlines bound work in a process. They cannot preserve upstream bandwidth. The [peer limiter](../how-to/configure-lockout-and-rate-limits.md) uses the socket peer address. Several users behind one proxy can share a limit. Adding a replica adds another set of local counters.

## Protected Assets

Treat a backup, a mounted credential directory, and an administrative token as separate sources of authority. Protect all three.

### Administrative Access

The [administrative listener](../reference/admin-api.md) checks a bearer token before processing requests. This credential permits registration changes, key operations, audit queries, and metrics collection. **A metrics collector that holds this token has administrative authority.**

Restrict the listener and access to the token. The server stores a verifier. Operators and collectors need the raw token. [Replace the verifier](../how-to/manage-keys-and-tls.md#replace-the-administrative-token) on every replica and update all consumers when rotating it. An administrative change can affect the entire issuer even when the request goes to one replica.

### Private Files and Signing Keys

The [private file loader](../../crates/persica-server/src/file_mode.rs) checks the opened file, including its type, size, and permissions. [Fixture exceptions](../reference/configuration.md#private-files-and-fixture-exceptions) exist for public test material. Keep them out of deployments that carry private data.

- **Token signing keys** stay on the host. A replica joining the [shared publication](architecture.md#key-management-model) must have matching private material for the active and staged keys. The public key set cannot restore those files.
- **TLS identity** depends on the selected [certificate mode](../reference/configuration.md#transport-security). Protect the private CA in internal mode. With automatic certificate management and PostgreSQL, Persica encrypts private ACME keys using a separate storage key. Keep that key with the recovery materials.
- **Proof nonces** rely on a shared [DPoP secret](../reference/configuration.md#dpop-nonces). A difference between replicas can lead to repeated challenges.

File permissions and clearing secret buffers on drop reduce exposure. A host administrator with access to process memory can still read live credentials.

### Database and Backups

The PostgreSQL driver connects without TLS. Use a protected local socket or a [local proxy with mutual TLS](../how-to/deploy-on-kubernetes.md). Allowing remote cleartext TCP in configuration adds no transport protection.

**A database copy can expose one-time password secrets.** The server stores the shared secret in [pending enrollment data](../../crates/persica-server/src/postgres/sessions.rs) and the [enrolled factor](../../crates/persica-server/src/postgres/principals.rs) without application-level encryption. Restrict database reads and protect snapshots, dumps, and restored test systems. See [RFC 6238, section 5.1](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.1).

Other records have different requirements.

- The store holds password verifiers, recovery code digests, and passkey public credentials. The authenticator retains the passkey's private key.
- Authorization codes, refresh tokens, and session handles use digests for lookup. Their associated records still contain sensitive information about principals and permissions.
- Registration and grant state controls access. Restoring an older snapshot can restore older permissions or undo later revocations. [Check the restored state](../how-to/backup-and-restore.md#check-the-restored-state) before using it.

### Audit Evidence

The [PostgreSQL adapter](../../crates/persica-server/src/postgres/audit_sink.rs) orders audit writes. A [database trigger](../../crates/persica-server/migrations/0004_admin_and_audit.sql) rejects row updates and deletes. This relies on the database owner preserving those controls.

A missing record does not establish that an operation failed. [Audit writes](../reference/observability.md#security-audit-events) can fail after a change commits. Preserve structured logs separately. Limit access to both sources because they can identify users and clients.

## Protocol Controls and Their Limits

Check which party can enforce a rule. The issuer validates a redirect, for example, but only the application knows which browser session started the request.

### Browser Sign-In and Consent

Persica checks registered redirects and requires PKCE with `S256`. The [web application](../how-to/connect-a-web-app.md) must keep its verifier private, match the returned `state` and `iss`, and validate the ID token and nonce.

The [issuer's pages](../reference/http-endpoints.md#compiled-html-pages-branding-and-security-headers) escape values and restrict script, style, and framing sources. A cookie correlates form submissions with pending requests. Consent identifies the requesting client and the requested permissions. An allowed metadata origin can still host an application the user does not intend to authorize. Review who can publish to each allowed host.

The password flow counts attempts before looking up an account, uses a dummy verifier for unknown accounts, and limits concurrent password checks. Different refusals can still take different amounts of time. For an enrolled account the server can reject an invalid second factor before a password comparison.

Persica accepts a TOTP time step or a recovery code only once. Passkey checks require user presence. User verification affects [sign-in strength](domain-model.md#closed-authentication-strength-mapping). An authenticator that always reports a zero counter provides no counter-based signal of reuse.

### Tokens and Replay

[Separate verifiers](../reference/specifications.md#signing-and-verification) check different token types and purposes. A protected API must still check its audience, the requested action, and the caller. A matching subject string alone cannot establish [who is acting](domain-model.md#core-domain-terms).

A bearer token depends on secrecy. For a sender-bound token, the API must [verify the DPoP proof](../how-to/verify-dpop-requests.md) or match the presented certificate to the token's confirmation claim. A DPoP nonce does not replace the API's replay check.

[Revoking a grant](../how-to/revoke-and-introspect-tokens.md) changes the result of a current state check. Offline verification can continue to succeed until the token expires. A shorter lifetime reduces that window. Use introspection when the API needs the current state.

### Workload Identity and Delegation

[Mutual TLS](../../crates/persica-server/src/mtls.rs) establishes possession of a certificate key. The server also checks the registered identity. For SPIFFE, the trust bundle must belong to the identity's trust domain. [SPIRE](../how-to/integrate-spire.md) remains responsible for attestation and credential delivery.

For [workload assertions](../how-to/federate-cloud-workloads.md), the operator chooses trusted issuers, keys, subjects, audiences, and permissions. Replay checks depend on [issuer policy](../reference/configuration.md#assertion-and-replay-policy). Delegated tokens can carry an actor chain in addition to the subject. An API that needs to restrict the acting service must check both.

### Outbound Connections

The destination determines which checks apply.

- **Client metadata and external keys.** The [fetcher](../../crates/persica-server/src/outbound_http.rs) checks resolved addresses, connects to a selected address, validates TLS for the original host, and refuses redirects. Keep the [test-only address exceptions](../reference/configuration.md#outbound-fetches) disabled. Limit which issuers and metadata hosts the server trusts.
- **Certificate renewal.** The [ACME client](../../crates/persica-server/src/acme/client.rs) uses the configured HTTPS directory and confines endpoints to that origin. The operator chooses the certificate authority and trust roots.
- **Trace export.** The operator selects an [OTLP collector](../reference/configuration.md#trace-export). By default the exporter allows cleartext HTTP only on loopback. Restrict access to traces and use a protected connection for a remote collector.

### Concurrent Requests and Retries

The store enforces [single-use transitions](domain-model.md#aggregate-state-lifecycles) across callers. Replaying a code or refresh token can revoke the grant. Administrative operations can span several commits. After a lost response, [check which writes completed](../reference/admin-api.md#partial-writes-and-retries) before deciding whether to retry.

## Residual Risks and Explicit Non-Goals

Persica depends on the security of client applications, authenticators, identity providers, infrastructure, and the software supply chain. A change to any of those assumptions warrants another review.

The [dependency checks](../reference/dependencies.md) constrain what enters a build. The [verification suites](../how-to/verify-and-rollback.md#selecting-the-checks-to-repeat) exercise selected behaviors. Neither establishes that the implementation is free of defects or certified for production.
