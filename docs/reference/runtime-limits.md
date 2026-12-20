# Connection and Storage Limits

Use these limits to interpret refusals and size a trial. They bound individual resources. For observed latency and memory use, see [benchmark results](benchmarks.md).

## Connections and Requests

Each [listener](configuration.md#server-settings) limits simultaneous connections separately. An excess connection closes before the TLS handshake. A failed socket accept delays the next attempt by 100 ms.

| Event | Deadline |
| --- | --- |
| Complete the TLS handshake | 10 seconds |
| Receive initial HTTP/2 headers | 10 seconds |
| Finish reading a request body | 15 seconds |
| Respond to a keepalive probe | 10 seconds |
| Idle with no active streams | 60 seconds |
| Reach maximum connection age | 30 minutes |

The server probes connections at 30-second intervals. Each HTTP/2 connection allows 100 concurrent streams, a 32 KiB header list, and a 16 KiB frame. The body reader accepts 65,536 bytes. See [HTTP errors](http-endpoints.md#endpoint-route-summary) and [gRPC transport](admin-api.md#grpc-transport) for response behavior.

For [mutual TLS](configuration.md#mutual-tls-listener), the peer chain can contain up to five certificates. The leaf limits are 16 KiB of DER, 64 extensions, and 64 subject alternative names. Each CA bundle file can contain up to 1 MiB.

## Work per Process

These limits apply with either storage mode.

- **Passwords.** Four Argon2id checks can run concurrently. A check that waits 100 ms for a free slot returns HTTP `429` with `Retry-After: 1`. Four checks require 76 MiB at the minimum memory cost or 256 MiB at the maximum, in addition to the rest of the process.
- **Signing.** A signing key set can publish 17 keys in total. The file signer admits up to 16 concurrent ML-DSA operations. After two seconds waiting for a slot, it reports an unavailable signer.
- **Peer limits.** Each [rate limiter](../how-to/configure-lockout-and-rate-limits.md#adjust-the-peer-limits) tracks up to 16,384 peers in 64 groups of 256. At capacity, it removes expired entries and can evict older windows.
- **Client quotas.** The server tracks up to 4,096 authenticated clients in 16 groups of 256. If a group has no free slot after expired windows clear, a new quota check can fail even with capacity in another group. Both peer and client windows last 60 seconds.

## Registration and Session Capacity

The in-memory and PostgreSQL registries support 4,096 and 12,800 clients respectively. Discovery limits the combined list to 1,024 distinct scopes. Startup rejects an oversized registry. An administrative write that would exceed the publication limits can return HTTP `503`.

The following capacities apply to the [in-memory adapters](../../crates/persica-server/src/memory). A [restart](state-and-reloads.md#what-survives-a-restart) discards their runtime state.

- **Principals and trust.** The registry holds 16,384 principals, 65,536 passkeys, and 256 trusted issuers. Both storage modes allow up to 32 passkeys per principal.
- **Sign-in attempts.** At 4,096 tracked names, the limiter removes expired windows and prefers to evict the oldest window below the attempt limit. If all windows are exhausted, it evicts the oldest.
- **Browser flows.** Parked requests, sessions, authentication challenges, and pushed requests each have 16,384 slots. If removing expired entries leaves no space, new work fails without evicting a live entry.
- **Grants and replay.** The stores hold 16,384 grants, 65,536 token records, and 65,536 replay entries. They reclaim eligible records before refusing new entries.
- **Audit.** After 16,384 records, each new record replaces the oldest. Sequence numbers continue to increase.

## Outbound Metadata Caches

The [outbound fetch policy](configuration.md#outbound-fetches) applies before a document enters a cache. Concurrent requests for the same document can share a fetch. Positive entries use a default lifetime of 300 seconds, bounded to 60 through 3,600 seconds.

- **External signing keys.** A process can cache 64 issuer key sets and track 64 fetches in progress. A missing key ID can trigger a refresh subject to the [issuer cooldown](configuration.md#federation-settings).
- **Client metadata.** A process can cache 256 clients, track 128 fetches in progress, and retain 512 negative results for 30 seconds. After five counted failures for a host, the resolver pauses requests to that host for 30 seconds.
