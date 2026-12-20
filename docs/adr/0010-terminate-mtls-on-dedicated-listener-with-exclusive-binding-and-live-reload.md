# 0010 Terminate mTLS on Dedicated Listener with Exclusive Binding and Live Reload

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `persica-server`, `carozo`

## Decision Context

RFC 8705 mutual-TLS client authentication and certificate-bound access tokens require TLS client certificate presentation and `CertificateVerify` handshakes. Requesting client certificates on the primary browser-facing listener triggers disruptive OS certificate-picker prompts for end users and exposes browser sessions to client-cert renegotiation edge cases. Furthermore, combining DPoP and mTLS confirmation claims on one token creates ambiguous resource-server validation semantics, and restarting the server to rotate CA or SPIFFE trust bundles causes outages across workload clusters.

## Chosen Decision

`persica-server` terminates mutual TLS on an optional, dedicated `[mtls]` TLS 1.3 HTTP/2 listener and advertises `mtls_endpoint_aliases` strictly for back-channel endpoints (`/oauth2/token`, `/oauth2/par`, `/oauth2/revoke`, `/oauth2/introspect`) and `/oauth2/userinfo`, keeping browser authorization and sign-in routes off the mTLS socket. A custom `MtlsClientCertVerifier` enforces TLS `CertificateVerify`, rejects leaf certificates carrying more than one SPIFFE URI SAN, separates general PKI root CAs from per-trust-domain `[mtls.spiffe_trust_bundles]` inside a closed `CertTrust` enum, and supports opt-in `self_signed_tls_client_auth` matched against client-registered JWKS certificates.

Inside `carozo`, `ConfirmationClaim` is a mutually exclusive enum (`DpopJkt` or `CertThumbprint`), so a single token never carries both `jkt` and `x5t#S256` bindings. Live trust-bundle rotation runs through `MtlsTrust`, which swaps an atomic `(TlsAcceptor, Arc<MtlsClientCertVerifier>, MtlsTrustSummary)` snapshot on periodic file-modification polling (`mtls.reload_interval_seconds`), `SIGHUP`, and staged `POST /admin/v1/tls/reload` or gRPC `ReloadTlsCertificate` calls that validate every bundle before publishing.

## Considered Alternatives

- **Optional client certificates on the primary public listener:** Multiplexing browser users and mTLS workloads on one port saves one TCP socket, but TLS `CertificateRequest` triggers browser certificate selection dialogs for every human sign-in.
- **Merging SPIFFE bundles into one global CA store:** Pooling all SPIFFE trust-domain roots into a single verifier lets any compromised trust domain mint valid leaf certificates for another trust domain; per-trust-domain `CertTrust` partitioning enforces strict domain isolation.
- **Allowing simultaneous `jkt` and `x5t#S256` confirmation claims:** Combining both sender-constraining claims on one access token forces ambiguous verification order on resource servers; mutual exclusion keeps sender binding unambiguous.
- **Restart-only CA and SPIFFE bundle rotation:** Reloading trust bundles only at process start interrupts active workload traffic whenever short-lived SPIRE bundles rotate.

## Expected Consequences

Workloads authenticate with PKI, SPIFFE, or self-signed X.509 certificates and receive `x5t#S256`-bound tokens without degrading human browser sign-in or dropping connections during CA bundle rotations. Deployments using RFC 8705 must route the dedicated `[mtls]` listener separately from the primary `[server]` listener and configure distinct trust bundles per SPIFFE trust domain. Issuing dual-bound DPoP plus mTLS tokens or terminating mTLS on `/oauth2/authorize` remains closed.
