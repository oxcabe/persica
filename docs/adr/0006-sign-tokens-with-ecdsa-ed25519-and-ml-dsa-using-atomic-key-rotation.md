# 0006 Sign Tokens with ECDSA Ed25519 and ML-DSA Using Atomic Key Rotation

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `carozo`, `carozo-crypto`, `persica-server`

## Decision Context

First-party token signing must balance classical interoperability, compact deterministic signatures, and post-quantum readiness without exposing private key material or breaking live clients during key rotation. Supporting post-quantum ML-DSA keys and signatures also enlarges JWS payloads and JWKS documents beyond classical limits, while unsafe key-lifecycle transitions can either invalidate live tokens prematurely or reactivate compromised retired keys.

## Chosen Decision

`carozo::Algorithm` defines a closed first-party signing and verification set consisting of `ES256`, `Ed25519` (RFC 9864), `ES384`, and `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` (RFC 9964 with `kty: "AKP"`, `SHAKE256` for `at_hash` and `c_hash`, RFC 9881 `seed` and `both` PKCS#8 parsing, and caller-supplied hedged randomness from `FileKeys`). First-party RSA signing is deferred from `carozo::Algorithm`.

The core builds every compact JWS signing input once and signs those exact bytes, projects public JWKS documents through a `PublicKeySet` type that cannot represent private JWK parameters, and enforces explicit post-quantum-capable ceilings (`MAX_SEGMENT_BYTES = 8_192`, `MAX_TOKEN_BYTES = 16_384`, `MAX_CLIENT_JWKS_BYTES = 49_152`, and `MAX_HEADER_LIST_SIZE = 32_768`). Key rotation transitions keys monotonically through `active`, `verify_only`, and `retired` states via atomic ring snapshots in `persica-server`, guarded in PostgreSQL by retention checks (preventing retirement while tokens can still verify) and permanent non-reactivation constraints.

## Considered Alternatives

- **Including first-party `RS256` or `PS256` signing:** Issuing RSA-signed tokens widens compatibility with legacy relying parties, but first-party RSA signing introduces Bleichenbacher and side-channel exposure in pure-Rust key generation and signing paths that ECDSA, Ed25519, and ML-DSA avoid.
- **Accepting legacy `EdDSA` instead of RFC 9864 `Ed25519`:** Using the polymorphic `EdDSA` JWS header forces extra curve dispatch at verification time; RFC 9864 fully specifies the `Ed25519` algorithm identifier.
- **Unbounded JWS and JWKS sizes:** Removing explicit byte limits simplifies parsing large post-quantum key sets, but unbounded buffers expose token and JWKS endpoints to memory exhaustion; explicit 8 KiB, 16 KiB, 32 KiB, and 48 KiB ceilings accommodate ML-DSA-87 while bounding memory per request.
- **Restart-based key rotation without state guards:** Rotating signing keys only on restart avoids atomic snapshot plumbing, but operator typos can drop active verification keys mid-flight or re-enable retired keys.

## Expected Consequences

Deployments can issue classical (`ES256`, `ES384`, `Ed25519`) or post-quantum (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) tokens with zero downtime across rotations and zero risk of leaking private JWK fields through `/oauth2/jwks`. Relying parties that require RSA-signed first-party tokens cannot consume tokens from `persica` directly, and operators configuring ML-DSA-87 must verify that downstream proxies accept HTTP/2 header lists up to 32,768 bytes and tokens up to 16,384 bytes. Reactivating a retired `kid` remains permanently closed.
