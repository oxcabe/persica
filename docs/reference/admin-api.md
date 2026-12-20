# Administrative API

The administrative listener serves REST, optional [gRPC](#grpc-transport), and [Prometheus metrics](observability.md#prometheus-metrics). For authenticated requests against a disposable server, see [Manage Registrations and Read Audit Events](../how-to/operate-admin-api-and-metrics.md).

## Requests and Responses

Use HTTP/2 over TLS 1.3 at `admin.listen`. All requests, including `GET /metrics` and gRPC health checks, share the per-peer `rate_limit.admin_requests_per_minute` quota. Send one `Authorization: Bearer <token>` header with the raw administrative token. The listener checks the rate limit and token before reading the body.

REST paths below start at `/admin/v1`. For example, `GET /clients` means `GET /admin/v1/clients`.

- Send JSON writes with `Content-Type: application/json`. Unknown fields in a registration, status, or key transition request produce `400 invalid_request`. The [TLS reload](#tls-certificates) request takes no body.
- Request bodies have a 65,536-byte limit and a 15-second read timeout. The header list limit is 32,768 bytes. [Client key sets](#client-authentication) have a lower size limit.
- Responses omit CORS headers and include `Cache-Control: no-store`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`. REST returns JSON for data and [most errors](#error-responses). Timestamps ending in `_ms` use Unix milliseconds.

## Registration Operations

Each collection supports the same operations. The path variable identifies a single entry. The list field contains an array of entries.

| Collection | Path | Item path | List field |
| --- | --- | --- | --- |
| [Clients](#client-registrations) | `/clients` | `/clients/{identifier}` | `clients` |
| [Principals](#principal-accounts) | `/principals` | `/principals/{subject}` | `principals` |
| [Trusted issuers](#trusted-issuers) | `/trusted-issuers` | `/trusted-issuers/{id}` | `trusted_issuers` |

IDs contain 1 to 64 ASCII letters, digits, or characters from `-._~`. REST accepts only raw path segments. An empty segment, `.`, `..`, or a segment containing `%` fails routing with `404`.

| REST request | HTTP success | Client RPC | Principal RPC | Trusted issuer RPC |
| --- | --- | --- | --- | --- |
| `GET` collection | `200` page | `ListClients` | `ListPrincipals` | `ListTrustedIssuers` |
| `POST` collection | `201` entry | `CreateClient` | `CreatePrincipal` | `CreateTrustedIssuer` |
| `GET` item | `200` entry | `GetClient` | `GetPrincipal` | `GetTrustedIssuer` |
| `PUT` item | `201` new or `200` replaced entry | `PutClient` | `PutPrincipal` | `PutTrustedIssuer` |
| `DELETE` item | `204` empty | `DeleteClient` | `DeletePrincipal` | `DeleteTrustedIssuer` |

Include the ID field named in the item path on POST. On PUT, omit the ID or match the path exactly. A mismatch returns `400` with `invalid_client_id`, `invalid_subject`, or `invalid_trusted_issuer_id`.

The corresponding gRPC methods require the ID in the request. For Put responses, `created` is `true` on insert and defaults to `false` on replacement.

**PUT replaces the registration.** Send the full desired settings, including any client authentication material. Omitted settings revert to their defaults except for an existing principal password. [Reconciliation](configuration.md#declarative-reconciliation) reads TOML and local verifier files. API requests carry the verifier strings themselves.

### List Cursors

`GET /clients?limit=1&after=catalog` requests the next client in ascending ID order. Each list accepts `limit` from 1 to 200, with a default of 50. Pass the string `next_cursor` as the URL-encoded `after` value. The next page excludes that ID. A full page can lead to an empty final page. Stop when `next_cursor` is absent. Repeated or unknown query parameters return `400 invalid_query`.

## Client Registrations

`POST /clients` accepts this minimal web client.

```json
{
  "identifier": "catalog",
  "client_type": "web",
  "redirect_uris": ["https://catalog.example.test/callback"],
  "scopes": ["openid"],
  "audience": ["https://api.example.test"]
}
```

The `201` response includes defaults and two read-only fields, `confidential` and `auth_method`. Sending either field back in a write returns `400 invalid_request`.

```json
{
  "identifier": "catalog",
  "client_type": "web",
  "redirect_uris": ["https://catalog.example.test/callback"],
  "scopes": ["openid"],
  "audience": ["https://api.example.test"],
  "confidential": false,
  "auth_method": "none",
  "grant_types": ["authorization_code", "refresh_token"],
  "issue_refresh_tokens": true,
  "require_pushed_authorization_requests": false,
  "dpop_bound_access_tokens": false,
  "tls_client_certificate_bound_access_tokens": false,
  "status": "active"
}
```

This `PUT /clients/catalog` request adds the `profile` scope and requires the client to push authorization requests.

```json
{
  "client_type": "web",
  "redirect_uris": ["https://catalog.example.test/callback"],
  "scopes": ["openid", "profile"],
  "audience": ["https://api.example.test"],
  "require_pushed_authorization_requests": true
}
```

The `200` response contains the full entry. This excerpt shows the changed fields.

```json
{
  "scopes": ["openid", "profile"],
  "require_pushed_authorization_requests": true
}
```

Creating, replacing, or deleting a client refreshes `scopes_supported` and `authorization_details_types_supported` in discovery.

### Client Fields

| Field | Rules |
| --- | --- |
| `client_type` | Required. Accepts `web` or `native`. |
| `redirect_uris`, `post_logout_redirect_uris` | Up to 16 distinct URIs per list, each at most 1,024 bytes. Use HTTPS without fragments or `localhost`. Native clients can also use HTTP with a loopback IP literal. Authorization code grants require `redirect_uris`. |
| `scopes` | Required. Supply 1 to 32 tokens, each up to 128 visible ASCII bytes excluding double quotes and backslashes. Persica sorts and deduplicates the tokens. |
| `audience` | Required. Supply 1 to 8 absolute URIs with hosts, each at most 512 bytes, without user information or fragments. Persica normalizes scheme, host, and default port. |
| `authorization_details_types` | Up to 32 distinct case-sensitive strings, each 1 to 128 visible ASCII bytes. |
| `access_token_lifetime_seconds` | From 1 to 86,400, within the signing key retention window. |
| `status`, `expires_at_ms`, `owner_contact` | Status defaults to `active`. Expiry must be positive. The contact accepts 1 to 128 printable ASCII bytes. |
| `max_token_lifetime_seconds`, `tokens_per_minute` | A positive lifetime cap and a quota from 1 to 60,000. The quota requires client authentication. |

`grant_types` defaults to `authorization_code` and `refresh_token`. An explicit JSON array must be nonempty and contain no duplicates. An empty repeated field in gRPC selects the default. `issue_refresh_tokens` adds or removes `refresh_token`. The resulting set must remain nonempty.

- `client_credentials` and the optional `introspect_audiences` URI list require a confidential client.
- `urn:ietf:params:oauth:grant-type:jwt-bearer` and `urn:ietf:params:oauth:grant-type:token-exchange` require confidential or federated authentication. Federated clients can use only these grants.
- Token exchange also requires `delegation_policy`. Set `allow_local_subject_tokens` to `true` or include up to 16 trusted issuer IDs in `allowed_subject_issuers`. `max_actor_depth` defaults to 1 and accepts 1 to 4. Optional `allowed_target_audiences` must stay within `audience`. The policy can set its own `max_token_lifetime_seconds`.

A delegation policy can include up to 16 `id_jag_targets`. Each requires `target_issuer`, `allowed_resources`, and `allowed_scopes`. Optional fields are `target_client_id` and `max_lifetime_seconds`. The latter defaults to 300 and accepts 1 to 300 within the signing key retention window.

### Client Authentication

Choose at most one row. Omitting all authentication fields, including on replacement, selects `none`. Responses never include `secret_verifier`.

| `auth_method` | Write fields |
| --- | --- |
| `client_secret_basic` | `secret_verifier` containing `sha256$` followed by the 43-character unpadded base64url digest |
| `private_key_jwt` | `jwks` containing a public JWK Set object with 1 to 8 unique key IDs and a maximum size of 49,152 bytes |
| `tls_client_auth` | One of `tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, `tls_client_auth_san_uri`, `tls_client_auth_san_ip`, or `tls_client_auth_san_email` |
| `self_signed_tls_client_auth` | `mtls_cert_thumbprints` containing up to 8 SHA-256 certificate thumbprints in unpadded base64url |
| `federated_jwt` | `federated_issuer_id` and `federated_subject_match` using a [subject rule](#trusted-issuers) |

Both `dpop_bound_access_tokens` and `tls_client_certificate_bound_access_tokens` default to `false`. Enabling both returns `400 conflicting_token_binding`.

### Client Key and Status Updates

- `PUT /clients/{identifier}/jwks` (`UpdateClientJwks`) takes the JWK Set itself, with `keys` as its only top-level field. It replaces the entire set and returns `200` with the updated client. Other authentication methods return `409 not_private_key_jwt`.
- `PUT /clients/{identifier}/status` (`SetClientStatus`) accepts `{"status":"suspended"}` or `{"status":"active"}`. A typical `200` response is `{"client_id":"catalog","status":"suspended","revoked_grants":0}`. gRPC calls the ID field `identifier`.

Suspending or deleting a client revokes its active grants. Reactivation cannot restore them. Include `"status":"suspended"` in a full replacement to preserve a suspension.

## Principal Accounts

`POST /principals` requires a unique `subject`, a unique sign-in `name`, and a `verifier`. Supply a valid Argon2id version 19 PHC string, up to 512 visible ASCII bytes, without a trailing newline. The [registration example](../how-to/operate-admin-api-and-metrics.md#register-clients-and-principals) reads a locally generated verifier. Responses never include it.

`PUT /principals/alice-sub` requires `name` on every write. This request changes an existing profile and preserves the password, TOTP enrollment, and passkeys.

```json
{"name":"alice","display_name":"Alice Example"}
```

The `200` response omits any previous email address because the replacement omitted `email`.

```json
{"subject":"alice-sub","name":"alice","display_name":"Alice Example","email_verified":false}
```

- On insert, omitting `verifier` from a PUT returns `400 verifier_required`. On update, supplying a new verifier replaces the password.
- `name` accepts 1 to 64 visible ASCII bytes. Optional `display_name` accepts 1 to 128 bytes without ASCII control characters.
- `email` accepts up to 254 visible ASCII bytes with one `@` between nonempty parts. `email_verified` defaults to `false` and requires `email` when true.

Deleting a principal removes the verifier, destroys the sessions, and revokes active grants.

### Factors and Lockouts

| Request | gRPC | Success |
| --- | --- | --- |
| `GET /principals/{subject}/factors` | `ListPrincipalFactors` | `200` with enrollment metadata |
| `DELETE /principals/{subject}/passkeys/{credential_id}` | `DeletePrincipalPasskey` | `204` after removing the passkey identified by its base64url ID |
| `DELETE /principals/{subject}/totp` | `DeletePrincipalTotp` | `204` after removing TOTP and remaining recovery codes |
| `DELETE /lockouts/{name}` | `ClearLockout` | `204` even if the sign-in name has no active lockout |

The REST factor response contains `totp_enrolled`, nullable `totp_algorithm`, `recovery_codes_remaining`, and `passkeys`. Each passkey has `credential_id`, `algorithm`, `sign_count`, `created_at_ms`, nullable `last_used_at_ms`, and `label`. gRPC groups TOTP data in an optional `totp` message. Use `ClearLockout` when the sign-in name cannot fit in a raw REST path segment.

## Trusted Issuers

`POST /trusted-issuers` accepts an issuer with a single matching subject.

```json
{
  "id": "build",
  "issuer_url": "https://issuer.example.test",
  "jwks_uri": "https://issuer.example.test/keys",
  "allowed_algorithms": ["ES256"],
  "allowed_grants": ["jwt_bearer"],
  "allowed_scopes": ["read"],
  "subject_rules": [{"kind":"exact","value":"builder"}]
}
```

The `201` response expands grant names and includes the defaults.

```json
{
  "id": "build",
  "issuer_url": "https://issuer.example.test",
  "jwks_uri": "https://issuer.example.test/keys",
  "allowed_algorithms": ["ES256"],
  "accepted_audiences": [],
  "allowed_grants": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
  "allowed_scopes": ["read"],
  "subject_rules": [{"kind":"exact","value":"builder"}],
  "replay_policy": "enforce_if_jti_present",
  "max_token_age_seconds": 3600,
  "enabled": true
}
```

The same defaults apply to `PUT /trusted-issuers/{id}`. Omitting `enabled` reactivates a disabled issuer.

- `issuer_url` must be unique. Specify exactly one key source, `jwks_uri` or a public `static_jwks` object with up to 32 verification keys. URLs require HTTPS and at most 512 bytes, without user information or fragments. Only `jwks_uri` permits a query.
- `allowed_algorithms` accepts `ES256`, `ES384`, `Ed25519` (also `EdDSA`), `RS256`, `PS256`, `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`. Include at least one.
- `allowed_grants` accepts `jwt_bearer`, `token_exchange`, and `id_jag` or their full URNs. The first two use the [client grant URNs](#client-fields). The last returns `urn:ietf:params:oauth:token-type:id-jag`. Include at least one grant. `allowed_scopes` follows the same rules as client scopes.
- `subject_rules` accepts 1 to 32 rules. Kinds `exact` and `prefix` require `value`. Kind `any` omits it and matches any nonempty subject. `accepted_audiences` accepts up to 16 entries. Each subject pattern or audience contains 1 to 256 visible ASCII bytes.
- `max_token_age_seconds` accepts 1 to 86,400. Other `replay_policy` values are `require_unique_jti` and `single_use_token_digest`.

## Audit Records

`GET /audit?event=admin_client_registered&limit=1` (`QueryAudit`) returns `200` with records in ascending sequence order.

```json
{
  "records": [{
    "seq": 1,
    "recorded_at_ms": 1797795711465,
    "event": "admin_client_registered",
    "fields": {"client":"catalog"}
  }],
  "next_cursor": 1
}
```

| Optional parameter | Meaning |
| --- | --- |
| `limit` | From 1 to 200, default 50 |
| `after_seq` | Exclusive unsigned 64-bit sequence number |
| `event` | One exact [event name](../../crates/carozo/src/audit/event.rs), such as `admin_principal_updated` or `trusted_issuer_registered` |
| `since_ms`, `until_ms` | Inclusive signed 64-bit time bounds on `recorded_at_ms`. The start cannot exceed the end. |

For the next page, send `after_seq=1` with the same filters. Preserve the integer precision of `next_cursor`. Sequences can have gaps. Stop when the cursor is absent. An unknown event or invalid range returns `400 invalid_query`. The `fields` object varies by event. gRPC serializes it as the string `fields_json`.

## Signing Keys

Each request returns `200` with `active_kid` and a `keys` array. POST requests take a body such as `{"kid":"next"}`. Key IDs accept 1 to 64 ASCII letters, digits, or characters from `-._`.

| Request | gRPC | Effect |
| --- | --- | --- |
| `GET /keys` | `ListKeys` | Reads lifecycle metadata |
| `POST /keys/stage` | `StageKey` | Loads `<kid>.pem` and publishes its public key in `/oauth2/jwks`. At most 17 keys can be published. |
| `POST /keys/promote` | `PromoteKey` | Switches signing and moves the previous active key to `verify_only` |
| `POST /keys/retire` | `RetireKey` | Removes the key from publication. Active keys and keys within retention return `409`. |

Entries have `kid`, `alg` (`algorithm` in gRPC), `status`, and `created_at_ms`. The `active` status adds `activated_at_ms`. The `verify_only` status adds `deactivated_at_ms` and `retire_at_ms`. The `retired` status adds `retired_at_ms`. The `staged` status adds no timestamp.

See [Rotate Signing Keys](../how-to/rotate-signing-keys.md) for staging files and checking publication across replicas.

## TLS Certificates

`GET /tls` (`GetTlsCertificate`) returns `200` with `fingerprint_sha256` in hexadecimal, `not_before_ms`, `not_after_ms`, and `chain_len`. gRPC wraps these fields in `certificate`.

`POST /tls/reload` (`ReloadTlsCertificate`) returns the same metadata after a local reload. File mode reads the configured certificate and key. Internal mode rotates the leaf. With ACME, the operation requires configured mutual TLS trust bundles and reloads only those bundles.

Persica validates any configured trust bundles before switching the certificate. Invalid material returns `400 invalid_mtls_trust_bundle` or `400 invalid_tls_certificate`. The previous configuration stays active.

## gRPC Transport

With `admin.grpc_enabled = true`, the listener serves [`persica.admin.v1.AdminService`](../../proto/persica/admin/v1/admin.proto). The proto defines every request, response, enum, and field number. When disabled, authenticated calls to these paths return HTTP `404`.

- Unary calls use `POST /persica.admin.v1.AdminService/{Method}` with `application/grpc` or `application/grpc+proto` and `authorization` metadata. If present, `TE` must be `trailers`. Use the proto field names and types. For example, `jwks_json` and `static_jwks_json` carry serialized JSON strings.
- Send one uncompressed frame with flag `0`. The 65,536-byte request limit includes the 5-byte frame header. Only `identity` encoding is supported. The decoder accepts 8 levels of nesting, 256 fields per message, and 256 items per repeated field. It rejects unknown tags and duplicate singular or `oneof` fields.
- `grpc-timeout` takes 1 to 8 digits followed by `H`, `M`, `S`, `m`, `u`, or `n`. The effective deadline uses the smallest of the requested timeout, the 15-second body timeout, and the 30-second RPC cap.
- [`grpc.health.v1.Health/Check`](../../proto/grpc/health/v1/health.proto) accepts an empty service name or `persica.admin.v1.AdminService`. It returns `SERVING` or `NOT_SERVING` from readiness checks. Other service names return `NOT_FOUND`. Streaming, `Health/Watch`, and reflection return `UNIMPLEMENTED`.

Both successful and failed RPCs return HTTP `200` with `application/grpc+proto` and `grpc-accept-encoding: identity`. Success includes one frame and `grpc-status: 0` in trailers. Errors use a trailers-only response with `grpc-status` and a percent-encoded `grpc-message` such as `not_found`.

## Error Responses

REST errors with bodies have one field, for example `{"error":"already_exists"}`. Empty responses have no JSON to decode.

| HTTP | gRPC | Condition or REST body |
| --- | --- | --- |
| `400` | `3 INVALID_ARGUMENT` | `invalid_request`, `invalid_query`, or a field error such as `invalid_verifier` |
| `401` | `16 UNAUTHENTICATED` | `unauthorized` with `WWW-Authenticate: Bearer realm="persica-admin"` |
| `404` | `5 NOT_FOUND` | `not_found` for a missing entry or factor. REST also returns this for an unknown path. |
| `405` | REST only | Empty body and an `Allow` header |
| `408` | `4 DEADLINE_EXCEEDED` | Body read timeout. REST closes the connection and returns an empty body. |
| `409` | `6 ALREADY_EXISTS` | `already_exists` for duplicate IDs, principal names, or issuer URLs |
| `409` | `9 FAILED_PRECONDITION` | State conflict such as `key_capacity`, `publication_changed`, `cannot_retire_active_key`, or `retention_not_elapsed` |
| `413` | `8 RESOURCE_EXHAUSTED` | Oversized request. REST returns an empty body. |
| `415` | REST only | `unsupported_media_type` |
| `429` | `8 RESOURCE_EXHAUSTED` | `temporarily_unavailable` with `Retry-After` in seconds |
| `503` | `14 UNAVAILABLE` | Store or publication unavailable. REST returns an empty body except for `tls_bootstrap_pending`. |

Malformed RPCs, including an HTTP method other than POST, return `3 INVALID_ARGUMENT`. Unsupported gRPC media subtypes, compression, or unknown RPC names return `12 UNIMPLEMENTED`. `13 INTERNAL` indicates an internal failure.

**A failed response can follow a committed write.** Persica saves a client suspension or deletion before revoking grants. Principal deletion precedes session and grant cleanup. After a temporary failure, check for intervening writes before retrying. Repeating the same operation retries cleanup. A repeated deletion can finish cleanup and still return `404` because the entry is already absent.
