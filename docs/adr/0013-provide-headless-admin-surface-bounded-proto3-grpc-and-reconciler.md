# 0013 Provide Headless Admin Surface Bounded Proto3 gRPC and Reconciler

**Status:** accepted on 2026-12-19
**Supersedes:** none
**Scope:** `persica-server`

## Decision Context

Administrative operations control signing key rotation, TLS reloads, client registrations, principal lifecycles, and trusted workload issuers. Exposing an administrative web console or mixing admin routes onto the public OAuth listener expands browser-session attack surfaces (XSS, CSRF, and CORS misconfiguration). At the same time, platform operators need both programmatic HTTP/JSON and gRPC control planes plus declarative GitOps convergence without pulling large gRPC frameworks (`tonic`, `prost`) or direct-database bootstrap bypasses into the server binary.

## Chosen Decision

Administration in `persica` is strictly headless and bound to an optional, isolated `[admin]` TLS 1.3 HTTP/2 listener with zero browser admin UI and zero CORS headers. Every administrative request authenticates against a constant-time `AdminTokenRing` Bearer token store that rotates live on `SIGHUP`. A unified `AdminControl` application facade implements all administrative validation and port calls once, serving both `/admin/v1/*` HTTP/JSON routes and an opt-in unary gRPC surface (`admin.grpc_enabled = false` by default) exposing `persica.admin.v1.AdminService` from [admin.proto](../../proto/persica/admin/v1/admin.proto) and authenticated `grpc.health.v1.Health/Check` with zero server reflection.

The gRPC transport uses a zero-dependency bounded linear Proto3 wire codec (`proto_wire.rs`) enforcing a 65,536-byte message ceiling, a nesting depth cap of 8, and strict rejection of unknown or duplicate Proto3 fields. Offline provisioning runs through `persica init`, `persica keygen`, and `persica hash-password`, while declarative convergence runs through client-only `persica reconcile`, which reconciles `[[trusted_issuers]]`, `[[clients]]`, and `[[principals]]` strictly over `/admin/v1/*` HTTP/2 endpoints.

## Considered Alternatives

- **Building an embedded admin web dashboard:** Shipping an HTML control panel simplifies ad-hoc manual clicks, but browser-facing administrative surfaces introduce CSRF, session hijacking, and UI maintenance costs outside the headless product scope.
- **Adopting `tonic` and `prost` for admin gRPC:** Generated gRPC stubs reduce manual codec work, but these crates add substantial transitive dependencies, build-script codegen, and permissive unknown-field decoding that conflicts with strict request rejection.
- **Adding a direct-database `persica bootstrap` CLI verb:** Writing clients and principals straight into PostgreSQL bypasses `AdminControl` validation, audit logging, and network segmentation; routing `persica reconcile` through `/admin/v1/*` preserves one auditable write path.
- **Permitting unauthenticated `grpc.health.v1.Health/Check` on `[admin]`:** Unauthenticated health probes on the admin socket leak listener metadata; requiring `AdminTokenRing` Bearer auth keeps the entire `[admin]` listener authenticated.

## Expected Consequences

HTTP/JSON, gRPC, and `persica reconcile` enforce identical domain invariants, strict field validation, and append-only audit records across one isolated listener while keeping the dependency tree lean. Adding new RPC methods to [admin.proto](../../proto/persica/admin/v1/admin.proto) requires updating the bounded `proto_wire.rs` codec and conformance tests directly, and operators must expose `/admin/v1/*` over private networks or service meshes rather than the public internet. An admin web dashboard, unauthenticated admin endpoints, and gRPC server reflection remain closed.
