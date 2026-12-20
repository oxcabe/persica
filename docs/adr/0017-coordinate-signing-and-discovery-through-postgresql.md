# 0017 Coordinate Signing and Discovery Through PostgreSQL

**Status:** accepted on 2026-12-20
**Supersedes:** 0006 (publication across replicas), 0016 (readiness caching)
**Scope:** `persica-server`

## Decision Context

A relying party can fetch keys from any replica before verifying a token from another replica. A restarting process can have an old configuration. Operators need to prepublish a replacement once, promote it under traffic, and retain every unexpired token's verification key. Private signing material must stay outside the database.

## Chosen Decision

Use the writable PostgreSQL primary as the authority for one issuer's public signing ring and client registry. The first writer seeds an empty ring. Subsequent startups load the committed ring. Each change compares the expected signing revision under an issuer row lock. Client writes advance a separate revision in the same transaction as the write.

Check revisions before serving metadata or using the keys. On change, validate local active and staged files against the public keys and render both documents before installing the snapshot. A replica that cannot join the publication fails readiness and refuses key-dependent requests. Liveness stays independent of storage.

Admit a token request with a short shared key lock after sampling its issuance time. Keep that generation's signer and verification directory until the request finishes. Bound the client policy by the signing lifetime recorded at admission. Use the database clock and the greatest recorded lifetime to set retirement deadlines. Keep retired identifiers reserved.

## Considered Alternatives

- A startup configuration on every replica can overwrite a committed rotation after a restart.
- Notifications and periodic polling alone leave an interval in which a replica can issue tokens or serve stale keys after a promotion.
- A transaction held for the full token exchange occupies a pool connection while the exchange needs other database operations.

## Expected Consequences

The common path adds a database round trip to key-dependent requests. During a database outage, clients can use previously cached public keys offline. Requests for new metadata fail until the primary is available.

Operators distribute identical active and staged files to all replicas, check each replica before promotion, and synchronize the database and application clocks. The database never distributes private keys or waits for a fixed number of replicas. A shorter policy cannot shorten an existing retention window. See [Rotating Signing Keys](../how-to/rotate-signing-keys.md).
