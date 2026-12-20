# 0004 Implement Pure-Rust TLS 1.3 Hybrid PQC and HTTP/2 Transport

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `persica-tls`, `persica-server`

## Decision Context

Default `rustls` providers rely on `aws-lc-rs` or `ring`, which introduce C and assembly code into the workspace build and violate the pure-Rust `#![forbid(unsafe_code)]` floor. Meanwhile, third-party pure-Rust provider wrappers lag behind RustCrypto releases, omit RFC 10024 hybrid post-quantum key exchange, or lack native key-to-certificate matching across P-256, P-384, and Ed25519 leaf keys. On the HTTP layer, supporting HTTP/1.1 on inbound listeners expands request-smuggling surface and head-of-line complexity, yet some external JWKS and metadata providers still require outbound HTTP/1.1 negotiation.

## Chosen Decision

The workspace provides `persica-tls`, an internal TLS 1.3-only `rustls::crypto::CryptoProvider` built directly over audited RustCrypto and dalek crates (`aes-gcm`, `chacha20poly1305`, `p256`, `p384`, `ed25519-dalek`, `x25519-dalek`, `ml-kem`, verify-only `rsa` for 2048 to 4096-bit outbound WebPKI chains, and `getrandom`). The provider offers RFC 10024 hybrid key exchange groups (`X25519MLKEM768` and `SecP384r1MLKEM1024`) ahead of classical ECDHE (`X25519`, `P-256`, `P-384`) and implements native `CertifiedKey::keys_match()` verification for P-256, P-384, and Ed25519 leaf keys so mismatched keypairs fail closed before listener activation.

All inbound `persica-server` listeners (`public`, `mtls`, and `admin`) run over `hyper` and `hyper-util` with ALPN restricted strictly to `h2`, 32,768-byte request header lists, and 65,536-byte request bodies. Outbound HTTPS fetches default to TLS 1.3 HTTP/2, while an explicit opt-in single-use outbound TLS 1.3 HTTP/1.1 fallback (`allow_http1_fallback`, backed by `httparse 1.10.1`) is confined strictly to `outbound_http.rs` and guarded by `cargo xtask gate-deps`.

## Considered Alternatives

- **Using `aws-lc-rs` or `ring` as the `rustls` provider:** Native C and assembly crypto delivers lower handshake latency, but both providers break the `#![forbid(unsafe_code)]` guarantee and require platform C toolchains for hermetic builds.
- **Depending on `rustls-rustcrypto`:** Adopting an external pure-Rust provider avoids maintaining provider glue, but upstream release cadence lagged behind RustCrypto updates, lacked RFC 10024 hybrid ML-KEM groups, and did not support full key-match checks.
- **Enabling HTTP/1.1 on inbound listeners:** Accepting HTTP/1.1 broadens compatibility with legacy proxies, but this choice exposes inbound endpoints to request-smuggling edge cases and removes HTTP/2 flow-control bounds.
- **Refusing outbound HTTP/1.1 unconditionally:** Requiring every external federated issuer and metadata host to advertise `h2` prevents interoperability with valid TLS 1.3 HTTP/1.1 WebPKI endpoints; confining single-use fallback to `outbound_http.rs` preserves inbound purity.

## Expected Consequences

Every inbound and outbound TLS session runs in pure Rust with TLS 1.3 and hybrid post-quantum negotiation, while inbound HTTP surfaces stay confined to bounded HTTP/2. Maintaining `persica-tls` requires tracking `rustls` provider traits and RustCrypto security advisories directly, and pure-Rust cryptography trades some raw handshake throughput compared to assembly-accelerated providers. TLS 1.2 support and inbound HTTP/1.1 parsing remain closed.
