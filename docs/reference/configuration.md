# Server Configuration and Startup Reference

[`persica serve --config`](cli.md#start-the-server) reads one TOML file at startup. To replace a registration in a running server, use [declarative reconciliation](#declarative-reconciliation) or the [administrative JSON API](admin-api.md). See [state and reloads](state-and-reloads.md) for what persists across restarts.

## Configuration File Schema

Every configuration needs four tables. Set the [server address](#server-settings), [token policy](#token-and-session-policy), [signing keys](#signing-keys), and [TLS identity](#transport-security). Choose optional sections by task.

- **Register applications and people** with [clients](#client-registrations), [principal accounts](#principal-accounts), and [password verification](#password-verification).
- **Manage browser requests and sign-in** with [CORS](#browser-origins), [lockout](#sign-in-lockout), [rate limits](#request-rate-limits), [branding](#sign-in-branding), and [WebAuthn](#webauthn-passkeys).
- **Operate the service** with [PostgreSQL](#postgresql-storage), the [administrative listener](#administrative-listener), and [telemetry](#trace-export).
- **Set proof and trust policies** for [DPoP](#dpop-nonces), [mutual TLS](#mutual-tls-listener), [federation](#federation-settings), [trusted issuers](#trusted-issuers), and [client metadata documents](#client-metadata-documents).

This minimal in-memory example assumes you [created a signing key](cli.md#generate-keys-and-verifiers) named `next.pem`. It has no client, principal, or administrative listener. For a server with sample registrations, see the [local configuration](../../config/example.toml). Use the public fixtures only for isolated tests.

```toml
[server]
listen = "127.0.0.1:8080"
issuer = "https://localhost:8080"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "./persica-data/keys"
active = "next"

[tls]
mode = "internal"
storage_dir = "./persica-data/tls"
```

Relative paths start at the process working directory, including paths in files that you pass to `--config` and `--file`. Use nonempty strings for paths and integers for time limits and counts. All ranges include both endpoints.

On a startup failure, `persica` writes a diagnostic to standard error and exits with status `1`. Check the named field for an unknown key, wrong TOML type, missing value, or value outside the permitted range.

### Private Files and Fixture Exceptions

Use owner-only permissions for private keys, credentials, and verifiers. The private file loader checks the open file for regular-file status, a 64 KiB size limit, UTF-8 text, and mode bits. A group or other permission bit causes a refusal that reports the octal mode. Use `chmod 600` for owner read and write access or `chmod 400` for read-only access. Missing and unreadable files produce separate path diagnostics.

On a platform that cannot check modes, the loader refuses private files. A fixture option can waive the mode check only for its matching public test material. All such options default to `false`. The loader compares key thumbprints or trimmed verifier and nonce text. It never grants the exception to a different file just because the name matches.

### Command-Line Interface Invocations

The [command-line reference](cli.md) covers the binary path, options, examples, and exit status. Use [`persica init`](cli.md#initialize-a-deployment) to create a configuration with new keys.

### Startup and Migration Log Records

See [startup and migration logs](observability.md#startup-and-migration-log-records) for the fields in `listening` and `migrated` records.

## Core Server, Policy, Signing Keys, and TLS

The public address clients use can differ from the socket where the process listens. Keep the public issuer stable when changing the listener or database.

### Server Settings

In `[server]`, set both `listen` and `issuer`.

- `listen` takes an IP address and port, such as `"127.0.0.1:8080"`. Port `0` requests an available port. Check the bound address in the `listening` record.
- `issuer` is the public HTTPS address that identifies this deployment. Supply an absolute URL with an empty path or `/` and no user information, query, or fragment. Persica preserves every byte. Adding a trailing slash changes the issuer.
- `max_connections` defaults to `1024` and accepts 1 to 16384 simultaneous public TLS connections. Excess connections close before the handshake.

#### Minted Byte Entropy Sources

`entropy` defaults to `"system"`. The operating system supplies random bytes through `getrandom`. Use this mode for every network deployment. The source supplies session and grant IDs, parked handles, authorization codes, token IDs, MFA challenge IDs, TOTP secrets, and recovery codes. Rotating refresh tokens, pushed request handles, and WebAuthn challenges each use 256 bits.

`"counter"` generates predictable bytes for isolated tests. It requires `accept_counter_entropy = true` (default `false`). A refusal names both fields. Anyone who can predict the counter can predict values such as authorization codes.

### Token and Session Policy

`[policy]` requires four positive lifetimes in seconds. The [minimal example](#configuration-file-schema) supplies all four.

- `access_token_lifetime_seconds` sets the access token lifetime.
- `refresh_token_lifetime_seconds` sets the refresh token lifetime.
- `authorization_code_lifetime_seconds` limits the time to exchange a code.
- `id_token_lifetime_seconds` sets the OpenID Connect ID token lifetime.

All lifetimes must be positive and fit in an unsigned 64-bit count of milliseconds. The remaining fields in `[policy]` are optional.

- `parked_request_lifetime_seconds` defaults to `300` and covers an authorization request awaiting sign-in or consent.
- `session_lifetime_seconds` defaults to `refresh_token_lifetime_seconds`.
- `par_request_lifetime_seconds` defaults to `60` and accepts 5 to 600. It controls the lifetime of a pushed authorization request (PAR) handle.
- `require_pushed_authorization_requests` defaults to `false`. Set it to `true` to require a pushed `request_uri` for every client on both authorization request methods and advertise that policy in discovery.

### Signing Keys

In `[keys]`, set `directory` to the key directory and `active` to a signing key ID. IDs contain 1 to 64 ASCII letters, digits, periods, underscores, or hyphens. The private key path is `<directory>/<kid>.pem`.

`verify_only` defaults to `[]`. Supply up to 16 distinct secondary IDs. The list must exclude `active`. With in-memory storage, startup loads the private files for all these IDs. With PostgreSQL, the settings seed an empty publication and the secondary keys start as staged.

Once PostgreSQL has a publication, startup follows its active and staged IDs. Those IDs still need local private files. Retiring keys use public material in the database. On `SIGHUP`, the configured IDs propose a new publication. See [signing key rotation](../how-to/rotate-signing-keys.md).

#### Signing Key Startup Refusals

Use unencrypted PKCS#8 PEM for P-256 (ES256), Ed25519, P-384 (ES384), or ML-DSA-44, ML-DSA-65, or ML-DSA-87. ML-DSA accepts the RFC 9881 `seed` and `both` encodings. An expanded key alone fails validation.

- A malformed document or unsupported algorithm names the file. The loader parses the key before applying the [private file check](#private-files-and-fixture-exceptions).
- A private key that differs from the publication for its ID causes a refusal. Restore the matching key or use a fresh ID for new material.
- `accept_fixture_key = true` permits only the signing fixture with thumbprint `4jDhvRcwTVeYWd5Pjua_aIgr9yjSalPtQejD_11TkQM`. The refusal identifies the thumbprint and option.

### Transport Security

`[tls]` configures the TLS 1.3 identity. Choose one `mode`. The parser rejects fields from another mode. Omitting `mode` selects `"files"`. The `init` command writes `mode = "internal"` unless you choose another mode.

#### Operator-Managed Certificate Files

In `"files"` mode, both paths are required.

```toml
[tls]
certificate = "/etc/persica/tls/cert.pem"
key = "/etc/persica/tls/key.pem"
reload_interval_seconds = 60
```

`certificate` names a PEM chain with the leaf first. `key` names the matching unencrypted PKCS#8 PEM private key for P-256, P-384, or Ed25519. Optional `reload_interval_seconds` enables polling for changes in file modification times every 1 to 86400 seconds. The default disables polling.

#### Internal Certificate Authority

In `"internal"` mode, `storage_dir` is required. This private directory (mode `0700`) holds `ca-cert.pem`, `ca-key.pem`, `leaf-cert.pem`, and `leaf-key.pem`. Clients trust the exported `ca-cert.pem`.

`leaf_lifetime_seconds` defaults to `604800` (7 days) and accepts 60 to 7776000. The server renews the leaf after two thirds of its lifetime. `key_type` selects `"p256"` (default) or `"p384"`.

#### Automatic Certificate Management

In `"acme"` mode, the server uses TLS-ALPN-01 validation and ACME renewal information. [Configure ACME](../how-to/manage-keys-and-tls.md) before serving.

- `directory_url` is required. Supply an HTTPS URL up to 2048 bytes without user information, query, or fragment. ACME endpoints and `Location` headers must stay on the directory origin. The client refuses redirects.
- `accept_terms_of_service` must be `true`. Review the CA terms first.
- Without `[store]`, set `storage_dir` to a private directory (mode `0700`) and omit `storage_key_file`.
- With `[store]`, set `storage_key_file` and omit `storage_dir`. The private file holds 32 bytes encoded as 43 canonical unpadded base64url characters. It protects the private ACME keys in PostgreSQL with HKDF-SHA256 and AES-256-GCM. Keep the same file across replicas and restores.
- Optional `contact_email` takes a bare address of 3 to 254 visible ASCII bytes with a single `@`, a nonempty local part, and a dot in the domain. Persica adds `mailto:` when registering it.
- Optional `ca_bundle` replaces the built-in WebPKI roots with the named PEM bundle for outbound ACME requests.
- `key_type` selects `"p256"` (default) or `"p384"`. `poll_interval_seconds` defaults to `300` and accepts 1 to 86400 for renewal checks and replica synchronization.

#### Transport Key Startup Refusals

For file-based TLS, check whether the message names the certificate or key path. An empty chain, undecodable certificate, malformed key, unsupported algorithm, or mismatch between the key and leaf prevents startup. A validity error reports `not_before_ms` before the validity interval or `not_after_ms` at or after expiry.

The transport fixture requires `accept_fixture_key = true` under `[tls]`. Its thumbprint is `FAYBEv_u0khnYEC7FJscaWsiUqEnLevzStDkk4EDCIg`. This option is specific to `"files"` mode. For the other modes, check the key type, private storage, and ACME storage selection before changing permissions.

## Clients, Principals, Passwords, and Traffic Guards

Startup registrations are optional. In memory, a restart rebuilds the configured entries. PostgreSQL inserts missing clients, principals, and trusted issuers. It preserves conflicting rows, including their credentials. To change an existing row, apply the [desired registration](#declarative-reconciliation) or use the [administrative API](admin-api.md). Check a fresh request that depends on the change.

### Client Registrations

Add one `[[clients]]` table per client. This native application accepts a loopback callback on a port that the application selects.

```toml
[[clients]]
identifier = "local-app"
client_type = "native"
redirect_uris = ["http://127.0.0.1/cb"]
scopes = ["openid"]
audience = ["https://api.example.test"]
```

The following four fields are required for every client. The default grants also require `redirect_uris`.

- `identifier` is unique. Use 1 to 64 ASCII letters, digits, or characters from `-._~`. The same alphabet and length apply to principal subjects and trusted issuer IDs.
- `client_type` accepts `"native"` or `"web"`.
- `scopes` lists 1 to 32 case-sensitive tokens of 1 to 128 visible ASCII bytes each. Exclude double quotes and backslashes. These are the default scopes when the request omits both `scope` and `authorization_details`.
- `audience` lists 1 to 8 absolute resource URIs with a host, up to 512 bytes each. Omit user information and fragments. The normalized values determine the access token `aud` claim.

The [registration limits](runtime-limits.md#registration-and-session-capacity) depend on the storage mode. They also cap the combined set of scopes published in discovery.

#### Redirect and Logout Addresses

`redirect_uris` is required for `authorization_code` and optional otherwise. `post_logout_redirect_uris` is optional and applies to `/oauth2/session/end`. Each list must contain 1 to 16 distinct absolute URIs of at most 1024 bytes each. Omit user information and fragments. Persica rejects `localhost` as a redirect host.

For a web application, register an HTTPS callback such as `https://app.example.test/cb`. Native clients can also use HTTP on `127.0.0.1` or `[::1]`. Only those HTTP loopback redirects can vary by port. All other bytes, including the path and query, must match.

#### Grants and Request Requirements

`grant_types` defaults to `["authorization_code", "refresh_token"]`. List each grant once. The result must permit at least one grant.

- `authorization_code` enables an interactive exchange.
- `refresh_token` enables rotating refresh tokens. If present, `issue_refresh_tokens` adds this grant when `true` or removes it when `false`. Omitting the flag keeps the grant list unchanged.
- `client_credentials` requires confidential authentication.
- `urn:ietf:params:oauth:grant-type:token-exchange` requires a confidential or federated client and a [delegation policy](#delegation-policy).
- `urn:ietf:params:oauth:grant-type:jwt-bearer` requires a confidential or federated client.

`require_pushed_authorization_requests` defaults to `false`. Enable it to require `POST /oauth2/par` for this client. A client cannot relax the [server policy](#token-and-session-policy).

`authorization_details_types` defaults to `[]`. Allow up to 32 distinct RFC 9396 type names of 1 to 128 visible ASCII bytes each. Requests with an unlisted type fail with `invalid_authorization_details`.

#### Client Authentication

Omit the authentication settings for a public client. Choose **one** method for an authenticated client.

- **HTTP Basic** uses `secret_verifier`, a path to a private file containing `sha256$` followed by 43 canonical unpadded base64url characters. See [token generation](cli.md#generate-keys-and-verifiers).
- **Private key JWT** (`private_key_jwt`) uses `jwks_file`, a path to a public JWK Set up to 49152 bytes. Supply 1 to 8 keys with distinct `kid` values and no private members. Use ES256, Ed25519, or ES384 keys, or `AKP` keys for ML-DSA-44, ML-DSA-65, or ML-DSA-87. Optional integer validity bounds must satisfy `nbf < exp` when both are present.
- **Certificate authentication** uses one [certificate identity or thumbprint list](#client-certificate-identities).
- **Federated JWT** requires both `federated_issuer_id` and `federated_subject_match`. Name a [trusted issuer](#trusted-issuers) and supply one [subject rule](#subject-match-rules). Only the JWT bearer and token exchange grants are available with this method.

Only confidential clients can introspect tokens. By default, they can inspect their own tokens. Set `introspect_audiences` to a nonempty list of [audience URIs](#client-registrations) to include tokens with at least one matching audience. Public and federated JWT clients cannot set it.

#### Client Secret Verifier Startup Refusals

A malformed digest or [private file error](#private-files-and-fixture-exceptions) names the path without disclosing the verifier. `accept_fixture_secret = true` requires `secret_verifier` in the same client and applies only to the [sample verifier](../../fixtures/credentials/sample-confidential.sha256).

#### Client Certificate Identities

For `tls_client_auth` on the [mutual TLS listener](#mutual-tls-listener), set one identity field. Text values are 1 to 512 bytes. Use printable ASCII for the distinguished name and visible ASCII without spaces for subject alternative names.

- `tls_client_auth_subject_dn` matches the RFC 4514 distinguished name.
- `tls_client_auth_san_dns` matches a DNS name.
- `tls_client_auth_san_uri` matches a URI, including a [SPIFFE ID](../how-to/integrate-spire.md).
- `tls_client_auth_san_ip` takes an IPv4 or IPv6 address.
- `tls_client_auth_san_email` takes a single address with one `@` between nonempty parts.

For `self_signed_tls_client_auth`, use `mtls_cert_thumbprints` alone. List 1 to 8 distinct SHA-256 thumbprints of DER leaf certificates, each encoded as 43 canonical unpadded base64url characters.

#### Token Binding and Lifetime

- `dpop_bound_access_tokens` defaults to `false`. Enabling it requires a [DPoP proof](#dpop-nonces) at the token endpoint and binds the token through `cnf.jkt`.
- `tls_client_certificate_bound_access_tokens` defaults to `false`. Enabling it requires a verified client certificate and binds the token through `cnf.x5t#S256`. The two binding options are mutually exclusive.
- `access_token_lifetime_seconds` overrides the [deployment lifetime](#token-and-session-policy) for this client.
- `max_token_lifetime_seconds` caps the client's access token lifetime. Both lifetime settings take positive seconds and have no client-specific default.

#### Lifecycle and Quotas

`status` defaults to `"active"`. A `"suspended"` client cannot use the protocol endpoints. The remaining fields are optional.

- `expires_at_ms` sets a positive Unix timestamp in milliseconds. At or after that time, the server refuses the client and records `client_expired_rejected`.
- `owner_contact` takes 1 to 128 printable ASCII bytes.
- `tokens_per_minute` limits an authenticated client to 1 to 60000 issuances per 60-second window on each replica. PostgreSQL does not combine these counters. Public clients cannot set this quota.

#### Delegation Policy

Token exchange requires `[clients.delegation_policy]`. The exchanged token preserves the subject and records the actor. Enable at least one source of subject tokens.

- `allow_local_subject_tokens` defaults to `false`.
- `allowed_subject_issuers` defaults to `[]`. List up to 16 distinct trusted issuer IDs.
- `max_actor_depth` defaults to `1` and accepts 1 to 4.
- Optional `max_token_lifetime_seconds` caps the exchanged token lifetime in positive seconds.
- Optional `allowed_target_audiences` restricts targets to a nonempty subset of the client's `audience`.

Use `[[clients.delegation_policy.id_jag_targets]]` for each target resource authorization server. The default list is empty. Add at most 16 targets for requests with `requested_token_type = "urn:ietf:params:oauth:token-type:id-jag"`.

Each target requires `target_issuer` (an external HTTPS issuer URL), `allowed_resources` (audience URIs), and `allowed_scopes` (a nonempty scope list). Optional `target_client_id` takes a registered client ID or a client metadata URL. `max_lifetime_seconds` defaults to `300` and accepts 1 to 300. See the [MCP configuration example](../../examples/mcp-agent-client/resource-as.example.toml).

### Principal Accounts

Add one `[[principals.accounts]]` table per sign-in account. This example uses a [password verifier](cli.md#hash-a-password) that you supply.

```toml
[[principals.accounts]]
subject = "person-42"
name = "river"
verifier = "./persica-data/secrets/river.phc"
```

- `subject` is required and unique. Use the [identifier rules](#client-registrations). Tokens carry it as `sub`.
- `name` is required and unique. Sign-in compares 1 to 64 visible ASCII bytes (`!` through `~`) exactly.
- `verifier` is required. Supply a path to a private file containing one Argon2id PHC string of up to 512 bytes.
- Optional `display_name` supplies the `name` claim at `/oauth2/userinfo` for the `profile` scope. Use 1 to 128 UTF-8 bytes without ASCII control characters.
- Optional `email` supplies the corresponding claim for the `email` scope. Use up to 254 visible ASCII bytes with a single `@` between nonempty parts.
- `email_verified` defaults to `false`. Setting it to `true` requires `email`.

#### Principal Verifier Startup Refusals

Duplicate subjects or names in the file identify the offending field. Invalid PHC syntax, an unsupported cost, or a [private file error](#private-files-and-fixture-exceptions) identifies the path. Set `accept_fixture_credential` under `[principals]` only for the public [demo credential](../../fixtures/credentials/demo.phc).

### Password Verification

`[passwords]` sets the cost of dummy Argon2id checks for unknown accounts. Match these values to the real verifiers. Changing the settings leaves existing hashes intact.

| Field | Default | Range |
| --- | --- | --- |
| `argon2_memory_kib` | `19456` | 19456 to 65536 KiB |
| `argon2_time_cost` | `2` | 2 to 16 passes |
| `argon2_parallelism` | `1` | 1 to 8 lanes |

### Browser Origins

Without `[cors]`, Persica permits no cross-origin reads. The table requires `origins`, a nonempty list of HTTP or HTTPS origins up to 256 bytes each. Supply only the scheme, host, and optional port. Omit user information, path, trailing slash, query, and fragment. Duplicate canonical origins cause startup to fail.

```toml
[cors]
origins = ["https://app.example.test"]
```

The policy covers discovery, the key set, and the token, revocation, and UserInfo endpoints. It does not enable cross-origin reads of the authorization page.

### Sign-in Lockout

`[lockout]` counts failed sign-in attempts for a submitted name in a fixed window. Reaching `max_attempts` within `window_seconds` blocks sign-in for `lockout_seconds`. The settings apply to both storage modes.

| Field | Default | Range |
| --- | --- | --- |
| `max_attempts` | `5` | 1 to 1000 |
| `window_seconds` | `60` | 1 to 86400 |
| `lockout_seconds` | `300` | 1 to 86400 |

### Request Rate Limits

`[rate_limit]` groups requests by the socket peer's IPv4 address or IPv6 `/64` prefix. Both settings accept 1 to 100000 requests per minute.

- `public_requests_per_minute` defaults to `600`. The public limit excludes `/healthz`, `/readyz`, discovery, the key set, and static assets.
- `admin_requests_per_minute` defaults to `120` for the administrative listener.

See [lockout and rate limits](../how-to/configure-lockout-and-rate-limits.md) for the effect of replicas and proxies.

## Durable Storage, Administration, Branding, and Observability

These optional settings control the database connection, private listener, sign-in appearance, and outbound traces. The embedded defaults leave PostgreSQL, the administrative listener, and trace export disabled.

### PostgreSQL Storage

Add `[store]` to use PostgreSQL 18. Set exactly one connection source. Persica refuses inline connection strings. Without this table, the server uses memory.

```toml
[store]
url_env = "PERSICA_DATABASE_URL"
```

- `url_env` names the variable containing the PostgreSQL URI. Use 1 to 128 ASCII letters, digits, or underscores. Start with a letter or underscore.
- `url_file` names a [private file](#private-files-and-fixture-exceptions) containing the URI. No fixture exception applies.

Each process maintains its own connection pool.

- `max_connections` limits the size of the pool. It defaults to `16` and accepts 1 to 256.
- `acquire_timeout_seconds` limits the wait for a connection. It defaults to `5` and accepts 1 to 300.
- `idle_timeout_seconds` closes unused connections. It defaults to `300` and accepts 1 to 86400.
- `statement_timeout_seconds` limits each PostgreSQL statement. It defaults to `5` and accepts 1 to 300.

The driver connects without TLS. By default, `allow_insecure_tcp = false` limits connections to Unix sockets or loopback (`127.0.0.0/8`, `::1`, or `localhost`). Setting it to `true` permits remote cleartext TCP. For a remote database, use an encrypted transport as described in [PostgreSQL deployment](../how-to/deploy-with-postgresql.md). The [PostgreSQL fixture](../../config/postgres.example.toml) uses public development material.

#### PostgreSQL Store Startup Refusals

Both `serve` and `migrate` reject invalid connection sources, out-of-range pool settings, and disallowed hosts. The diagnostic identifies an unset environment variable, a private file error, an empty or malformed URI, or a connection failure without printing database credentials.

- **Pending migrations** prevent `serve` from starting. Check the reported count and run [`persica migrate`](cli.md#migrate-a-database) as the migration owner. The command requires `[store]`.
- **Invalid history or binding** stops both commands. Check migration checksums, the schema version, and the issuer binding against the binary and [backup](../how-to/backup-and-restore.md).
- **Issuer mismatch** reports the stored and configured issuers. Confirm the database destination and exact `server.issuer` before restarting.

### Administrative Listener

Add `[admin]` for [administrative requests](admin-api.md) under `/admin/v1/` and [metrics](observability.md) at `/metrics` on a separate TLS 1.3 and HTTP/2 socket. Both fields in the example are required.

```toml
[admin]
listen = "127.0.0.1:8443"
token_verifier = "./persica-data/secrets/admin-token.sha256"
```

- `listen` takes an IP address and port. Use a distinct socket from the public and mutual TLS listeners. Each listener uses its own connection limit. The administrative limit equals `server.max_connections`.
- `token_verifier` names a private file containing `sha256$` followed by 43 canonical unpadded base64url characters. Supply the raw token when making requests.
- `grpc_enabled` defaults to `false`. Set it to `true` for unary `persica.admin.v1.AdminService` and `grpc.health.v1.Health/Check` on the same socket.

#### Administrative Token Startup Refusals

Startup rejects an invalid verifier or [private file](#private-files-and-fixture-exceptions) before opening the listeners. `accept_fixture_token = true` applies only to the [development admin verifier](../../fixtures/credentials/admin-token.sha256). If startup reports an address already in use, check all configured listener addresses and other running processes.

### Sign-in Branding

`[branding]` has two optional fields. Omit both for the built-in appearance.

- `title` supplies 1 to 128 UTF-8 bytes without ASCII control characters. The renderer escapes the text in the HTML `<title>`.
- `override_css` names a regular UTF-8 stylesheet of at most 32768 bytes. The browser loads `/assets/override.css` after `/assets/persica.css`. Override the `--p-*` custom properties for light and dark themes.

#### Branding Startup Refusals

Startup checks the title and reads the stylesheet once. CSS diagnostics identify the path and reason. Check for invalid UTF-8, a backslash, or ASCII control bytes other than tab, LF, and CR. The loader also rejects `@import`, `url(`, `image-set(`, `expression(`, and `</style` in any ASCII letter case.

### Trace Export

Add `[telemetry]` to export OpenTelemetry traces over HTTP/2. For example, a local OTLP collector can accept gRPC on port 4317.

```toml
[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
```

- `otlp_endpoint` is required. Supply an HTTPS or HTTP URL up to 2048 bytes. Omit user information, whitespace, control bytes, query, and fragment.
- `allow_insecure_http` defaults to `false`. Only loopback addresses and `localhost` accept HTTP unless you explicitly permit cleartext connections to other hosts.
- `protocol` defaults to `"grpc"`. It posts to `/opentelemetry.proto.collector.trace.v1.TraceService/Export`. With `"http"`, the exporter posts `application/x-protobuf` to the configured path or `/v1/traces` for an empty path or `/`.
- `service_name` sets `service.name`. The default is `"persica"`. Use 1 to 128 UTF-8 bytes without ASCII controls.
- Optional `ca_bundle` replaces the built-in WebPKI roots with the named PEM bundle for HTTPS.
- Optional `authorization_header_file` names a private file containing the complete outbound `Authorization` header value.
- `export_interval_seconds` defaults to `5` and accepts 1 to 60.
- `max_queue_size` defaults to `2048` spans and accepts 64 to 8192. When full, the queue drops spans and increments `persica_telemetry_dropped_spans_total`.

#### Telemetry Startup Refusals

A URL, protocol, name, or bounds error identifies the field. For HTTPS, check that the configured CA bundle contains valid PEM certificates. A [private file error](#private-files-and-fixture-exceptions), an empty value, or invalid HTTP header characters prevent startup. The diagnostic omits the header contents.

## MFA, Proof-of-Possession, Workloads, and MCP

Enable only the mechanisms your clients use. Each section below describes a separate TOML table.

### WebAuthn Passkeys

Add `[webauthn]` for resident passkeys. The `/oauth2/webauthn/*` routes and `/assets/webauthn.js` return HTTP `404` without it. See the [passkey example](../../config/passkey.example.toml).

```toml
[webauthn]
rp_id = "localhost"
rp_name = "Local sign-in"
allowed_origins = [
  "https://localhost:8080",
]
```

All three fields are required.

- `rp_id` is a lowercase DNS domain or `localhost`. Use 1 to 253 bytes with labels of 1 to 63 bytes. Each label starts and ends with a letter or digit and can include hyphens.
- `rp_name` is the relying party display name. Use 1 to 128 UTF-8 bytes without control characters.
- `allowed_origins` lists 1 to 16 distinct HTTPS origins. Each host must match `rp_id` or a subdomain of it. Include a nondefault port when the browser origin has one.

#### WebAuthn Policy Startup Refusals

The field diagnostic distinguishes an invalid relying party ID, invalid name, empty or oversized list, duplicate origin, malformed origin, or host mismatch. Remove IP literals, uppercase host letters, and all-numeric final labels. An origin cannot contain a path, trailing slash, user information, query, or fragment.

### DPoP Nonces

`[dpop]` controls proof nonces independently of bearer-only requests. See the [service and DPoP example](../../config/services-dpop.example.toml).

- `require_nonce` defaults to `true`. When a client submits a proof or the server requires one, the client needs a fresh nonce for that endpoint.
- `nonce_lifetime_seconds` defaults to `120` and accepts 20 to 3600. The nonce time bucket spans half the configured lifetime.
- `nonce_secret` names a private file containing the HMAC-SHA256 key. Use 32 bytes encoded as 43 canonical unpadded base64url characters. If omitted, each process generates an ephemeral key from operating system randomness. Share one persistent file across replicas.

#### DPoP Nonce Secret Startup Refusals

`accept_fixture_nonce_secret = true` requires `nonce_secret` and permits only the [development nonce key](../../fixtures/credentials/dpop-nonce.key). Check the [file mode](#private-files-and-fixture-exceptions) and encoding if the loader refuses the key. Without a file, failure to obtain randomness prevents startup.

### Mutual TLS Listener

Add `[mtls]` for client certificates on a separate TLS 1.3 and HTTP/2 socket. The public listener continues to accept connections without requesting a client certificate.

- `listen` is required. Choose an IP address and port distinct from the public and administrative sockets.
- `public_url` is required. Use a root HTTPS URL under the [issuer syntax rules](#server-settings). Discovery advertises it through `mtls_endpoint_aliases`.
- `max_connections` defaults to `server.max_connections` and accepts 1 to 16384.
- `reload_interval_seconds` optionally enables polling for trust bundle changes every 1 to 86400 seconds in all TLS modes. The default disables polling.

Configure at least one source of client trust.

- `client_ca_certs` defaults to `[]`. List paths to PEM CA bundles for certificate chains.
- `spiffe_trust_bundles` defaults to an empty table. Map each SPIFFE trust domain to its own PEM CA bundle path. Use 1 to 255 lowercase ASCII letters, digits, or characters from `._-`. Quote domain keys containing periods. See [SPIRE integration](../how-to/integrate-spire.md).
- `allow_self_signed` defaults to `false`. Enabling it permits [registered self-signed certificates](#client-certificate-identities). The listener still checks the TLS signature, leaf size, validity, non-CA status, and extended key usage.

Use `SIGHUP` to reread the three trust settings. To reload the current bundle files, use `POST /admin/v1/tls/reload` or gRPC `ReloadTlsCertificate`. See [state and reloads](state-and-reloads.md) for the effect on each TLS mode.

### Federation Settings

`[federation]` controls remote JWK Set fetches for external issuers.

- `jwks_ca_bundle` adds a PEM CA bundle to the built-in WebPKI roots.
- `jwks_refresh_cooldown_seconds` defaults to `30` and accepts 1 to 3600. It limits forced refreshes for an unknown `kid` per issuer.
- `allow_private_jwks_for_tests` defaults to `false`. Enabling it permits nonpublic IP destinations. Reserve it for isolated tests.
- `allow_http1_fallback` defaults to `false`. See [outbound fetches](#outbound-fetches) for the effect on protocol negotiation.

### Trusted Issuers

Add one `[[trusted_issuers]]` table per external identity provider. The default list is empty. The example allows one subject to use the JWT bearer grant.

```toml
[[trusted_issuers]]
id = "build"
issuer_url = "https://id.example.test"
jwks_uri = "https://id.example.test/keys"
allowed_algorithms = ["ES256"]
allowed_grants = ["jwt_bearer"]
allowed_scopes = ["build:read"]

[[trusted_issuers.subject_rules]]
kind = "exact"
value = "build-worker"
```

Both `id` and `issuer_url` must be unique. Use the [identifier rules](#client-registrations) for `id`. The HTTPS issuer URL can include a path and must match `iss` byte for byte. Omit user information, query, and fragment. The maximum length is 512 bytes.

#### Issuer Verification Keys

Choose exactly one key source.

- `jwks_uri` takes an HTTPS URL up to 512 bytes without user information or fragment. A query is allowed.
- `static_jwks` takes a TOML string containing public JWK Set JSON.
- `static_jwks_file` names a public JWK Set JSON file to read at startup.

The set can contain up to 65536 bytes and 64 raw entries, with 1 to 32 signing keys. `allowed_algorithms` must list 1 to 8 distinct verification algorithms. Accepted names are `ES256`, `ES384`, `Ed25519` (also `EdDSA`), `RS256`, `PS256`, `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`.

#### Subject Match Rules

`subject_rules` requires 1 to 32 tables. The same rule syntax applies to `clients.federated_subject_match`.

- `kind = "exact"` matches the entire external subject.
- `kind = "prefix"` matches the start of the external subject.
- `kind = "any"` accepts any subject and forbids `value`.

For `"exact"` and `"prefix"`, supply a `value` of 1 to 256 visible ASCII bytes.

#### Assertion and Replay Policy

- `allowed_grants` requires one or more of `"token_exchange"`, `"jwt_bearer"`, and `"id_jag"`. The corresponding [grant URNs](#grants-and-request-requirements) and `urn:ietf:params:oauth:token-type:id-jag` are also valid here.
- `allowed_scopes` requires a nonempty [scope list](#client-registrations) that caps what the issuer can grant.
- `accepted_audiences` defaults to `[]`. List up to 16 additional `aud` values of 1 to 256 visible ASCII bytes each. ID-JAG assertions always require `server.issuer` as the sole audience.
- `max_token_age_seconds` limits `exp - iat`. It defaults to `3600` and accepts 1 to 86400.
- `enabled` defaults to `true`. Set it to `false` to reject assertions from this issuer.

`replay_policy` defaults to `"enforce_if_jti_present"`, which checks reuse when the assertion includes `jti`. Choose `"require_unique_jti"` to require that claim or `"single_use_token_digest"` to record a digest of each assertion until expiry.

### Client Metadata Documents

`[cimd]` controls Client ID Metadata Document (CIMD) resolution. By default, `enabled = false` and URL client IDs fail without a network request. Enabling resolution advertises `client_id_metadata_document_supported` in discovery.

```toml
[cimd]
enabled = true
allowed_hosts = ["app.example.test"]
allowed_audiences = [
  "https://api.example.test",
]
allowed_scopes = ["example:read"]
```

#### Host Selection

`mode` defaults to `"allowlist"`. In this mode, supply a nonempty `allowed_hosts` list when enabled. Mode `"public"` permits globally routable hosts and rejects a nonempty `allowed_hosts` list. `denied_hosts` takes precedence in both modes. Both lists default to `[]`.

Use DNS names or IP literals of at most 255 bytes. Omit scheme, port, and path. The parser normalizes case and IP addresses. A client metadata URL must use HTTPS and include a nonroot path. The maximum length is 512 bytes.

#### Dynamic Client Policy

- `allowed_audiences` and `allowed_scopes` are required when enabled. Use nonempty lists under the [client audience and scope limits](#client-registrations).
- `authorization_details_types` defaults to `[]`. Use up to 32 distinct [authorization detail types](#grants-and-request-requirements). Discovery includes them in `authorization_details_types_supported`.
- `require_par` and `dpop_bound_access_tokens` each default to `false`. Enable them to require PAR or DPoP.
- `allow_public` defaults to `true` and permits an omitted `token_endpoint_auth_method` or `"none"`.
- `allow_private_key_jwt` defaults to `true` and permits `"private_key_jwt"` with 1 to 8 inline public keys in `jwks`. A remote `jwks_uri` fails validation. Enable at least one authentication method when using CIMD.
- Optional `max_token_lifetime_seconds` caps access token lifetimes in positive seconds.
- Optional `ca_bundle` adds a PEM CA bundle to the built-in WebPKI roots. `allow_loopback_for_tests` permits nonpublic destinations for isolated tests. It and `allow_http1_fallback` default to `false`.

#### Outbound Fetches

Federation and CIMD each have their own `allow_http1_fallback` flag. Both require TLS 1.3 and prefer HTTP/2. Enabling the flag permits a single-use HTTP/1.1 connection if the peer negotiates `http/1.1` or omits ALPN.

Both clients refuse redirects and enforce a 5-second deadline. Public IP checks exclude loopback, private, and metadata addresses by default. The body limit is 64 KiB for external JWK Sets and 32 KiB for client metadata.

### Mutual TLS and Federation Startup Refusals

- An empty trust configuration, unreadable bundle, empty bundle, or bundle over 1 MiB prevents mutual TLS startup. Check the named path and SPIFFE domain.
- For outbound requests, check the configured CA file if the error reports a bundle load or parsing failure.
- For an issuer error, check the key source, URL, algorithm names, subject rules, and replay policy. Static JWK Sets reject private key material, symmetric algorithms, and `none`. RSA verification keys require a 2048 to 4096 bit modulus and an odd exponent of at least 65537.
- For a client error, check for conflicting authentication methods, incompatible token bindings, missing delegation policy or subject source, and invalid ID-JAG targets. For CIMD, check the host mode and required limits and enable at least one authentication method.

## Declarative Reconciliation

Use a separate TOML file for [`persica reconcile --file`](cli.md#reconcile-registrations). The only top-level collections are `clients`, `principals`, and `trusted_issuers`. Omit server settings and fixture exceptions. This `state.toml` registers a client and the person who signs in.

```toml
[[clients]]
identifier = "local-app"
client_type = "native"
redirect_uris = ["http://127.0.0.1/cb"]
scopes = ["openid"]
audience = ["https://api.example.test"]

[[principals]]
subject = "person-42"
name = "river"
verifier_file = "./persica-data/secrets/river.phc"
```

### Replacement and Credentials

Each listed entry replaces a registration by identifier. Include all the settings you want to keep. Optional fields generally revert to their defaults when omitted.

- **Clients** use `[[clients]]` and the [client registration fields](#client-registrations). For HTTP Basic, supply one private file path in `secret_verifier_file` or `secret_verifier`. Omitting all authentication fields requests a public client. Grants that require authentication will then fail validation.
- **Principals** use `[[principals]]`. The startup file uses `[[principals.accounts]]`. Supply [account fields](#principal-accounts) and a private path in either `verifier_file` or `verifier` for a new subject. On an existing subject, omitting both paths preserves the password and enrolled factors.
- **Trusted issuers** use `[[trusted_issuers]]` with the [issuer fields](#trusted-issuers) and exactly one verification key source.

The reconciler reads the files locally. The [administrative JSON API](admin-api.md) receives verifier strings in `secret_verifier` and `verifier`, and JWK Set objects in `jwks` and `static_jwks`. File paths stay on the machine running the command.

### Deletion Scope and Order

Without `--prune`, every unlisted entry survives. With `--prune`, each collection controls its own deletion scope. Place empty lists at the top of the file, before any table heading.

| Collection | With `--prune` |
| --- | --- |
| Omitted | Keep all entries. |
| One or more tables | Delete unlisted entries. |
| Empty, such as `clients = []` | Delete all entries of this kind. |

Deleting a principal removes its credentials and factors. Remove obsolete startup entries too. PostgreSQL startup can insert a missing registration again.

1. The reconciler validates the TOML and local files. With `--prune`, it inventories every declared collection, up to 1000 pages each, and checks for missing verifiers on new subjects. If both clients and issuers appear, each referenced issuer must appear in the desired list.
2. It creates or replaces trusted issuers, then clients, then principals. A failed write stops the run before pruning.
3. With `--prune`, it deletes stale clients, then trusted issuers, then principals.

Each request commits independently. If a later write or deletion fails, earlier changes persist. Run one reconciler at a time and pause other administrative writes during pruning. Resolve name or issuer URL conflicts before changing an identifier.
