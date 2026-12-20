# 0007 Enforce Witness-Typed JWT Verification Refresh Rotation and Isolated External RSA

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `carozo`, `carozo-crypto`

## Decision Context

Authorization servers verify multiple distinct JWT types, including access tokens, ID tokens, logout hints, client assertions, DPoP proofs, federated workload assertions, and identity assertion authorization grants. Sharing a single generic `VerifiedJwt` struct across these flows invites cross-protocol token-substitution bugs. Simultaneously, long-lived refresh tokens require theft detection under concurrent use, and cloud workload identity providers commonly sign external assertions with `RS256` or `PS256` even when first-party signing excludes RSA.

## Chosen Decision

`carozo` models JWT verification through seven closed, purpose-typed witness structs: `VerifiedAccessToken`, `VerifiedIdToken`, `VerifiedIdTokenHint`, `VerifiedClientAssertion`, `VerifiedDpopProof`, `VerifiedExternalAssertion`, and `VerifiedIdJagAssertion`. Each witness constructor enforces the exact `typ`, `iss`, `aud`, lifetime, and cryptographic requirements for its protocol role so callers cannot substitute one verified token for another at compile time.

Every minted token carries a 128-bit `jti` drawn from `Entropy`, and stored bearer secrets and handles use 32-byte domain-separated SHA-256 `TokenHash` digests. Refresh tokens rotate on every redemption; presenting a previously rotated refresh token triggers an atomic compare-and-swap revocation of the entire grant family. To verify external cloud workload assertions without widening first-party cryptography, `carozo::external_key` isolates verify-only `ExternalAlgorithm` (`RS256`, `PS256`) and `ExternalKeySet` over `rsa 0.10.0` (compiled with `encoding` and `pkcs1v15` features only, zero signing and zero entropy, enforcing 2048 to 4096-bit moduli and odd exponents `e >= 65537`).

## Considered Alternatives

- **One shared `VerifiedClaims` type with runtime `typ` checks:** Using a single verified JWT struct reduces type definitions, but downstream handlers can accidentally pass an ID token or `id_token_hint` into an access-token or assertion consumer.
- **Reusable refresh tokens without family revocation:** Keeping refresh tokens static until expiry simplifies client retry behavior on flaky networks, but silent token theft remains undetected until expiry.
- **Adding `RS256` and `PS256` directly to `carozo::Algorithm`:** Unifying internal and external algorithms avoids a second key-set type, but this choice exposes RSA verification to first-party signing, DPoP, and `private_key_jwt` surfaces where classical curves and ML-DSA are mandatory.
- **Plain unprefixed SHA-256 hashes for stored tokens:** Hashing raw bytes without domain separation enables cross-table digest collisions if two token families ever share entropy inputs; domain-separated `TokenHash` prevents cross-kind confusion.

## Expected Consequences

Type-level witnesses eliminate cross-protocol JWT confusion across all core flows, refresh-token replay revokes compromised grant families atomically, and federated workload verification interoperates with RSA-signing cloud issuers without adding RSA signing or RNG code to `carozo-crypto`. Adding a new JWT profile requires introducing a dedicated witness type and verification rules, and clients using refresh tokens must serialize concurrent refresh attempts per grant family to avoid triggering replay revocation. Passing an `ExternalKeySet` into first-party signing or client-assertion verification remains impossible by construction.
