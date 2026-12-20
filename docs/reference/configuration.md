# Server Configuration and Startup Reference

This reference specifies the command-line interface, structured JSON startup logs, TOML configuration schema, entropy source controls, and startup refusal tables for `persica`. Operators and integrators use this document to look up exact option syntax, field constraints, default values, and startup failure diagnostics. For complete working examples, see [config/example.toml](../../config/example.toml) for in-memory development, [config/passkey.example.toml](../../config/passkey.example.toml) for WebAuthn passkeys and TOTP on `https://localhost:8080`, [config/services-dpop.example.toml](../../config/services-dpop.example.toml) for `private_key_jwt`, `client_credentials`, PAR, and DPoP, and [config/postgres.example.toml](../../config/postgres.example.toml) for PostgreSQL persistence.

## Command-Line Interface Invocations

The `persica` binary accepts a closed set of subcommands and options. Any unrecognized argument, missing configuration path, duplicate `--config` option, or duplicate command verb writes one message to standard error and exits with status `1`.

| Invocation | Behavior | Exit status |
| --- | --- | --- |
| `persica serve --config <path>` | Loads configuration, keys, TLS configuration (`persica-tls`), and adapters, binds `server.listen`, and serves HTTPS traffic until signaled. | `0` on clean shutdown, `1` on startup failure |
| `persica --config <path>` | Shorthand equivalent of `serve --config <path>` (`serve` is the default subcommand when omitted). Also accepts `--config=<path>`. | `0` on clean shutdown, `1` on startup failure |
| `persica migrate --config <path>` | Requires a `[store]` table, applies embedded PostgreSQL migrations idempotently, binds `instance.issuer`, logs `"migrated"`, and exits. | `0` on success, `1` on failure |
| `persica init --dir <path> --issuer <url> [--listen <addr>] [--store memory\|postgres] [--tls internal\|acme\|files] [--key-alg es256\|es384\|ed25519\|mldsa44\|mldsa65\|mldsa87] [--if-missing]` | Offline, database-free scaffold that creates mode-`0700` subdirectories, mode-`0600` non-fixture signing key, admin token verifier, DPoP nonce key, optional ACME storage key, and `persica.toml` (configuring `url_env = "PERSICA_DATABASE_URL"` when `--store postgres` is set). Prints a JSON summary (never echoing plaintext secrets unless a generated admin token is printed once at creation). Pass `--if-missing` to exit `0` without overwriting when `<dir>/persica.toml` already exists. | `0` on success, `1` on failure |
| `persica keygen --kind signing\|dpop\|token [--alg <alg>] [--kid <id>] --out <path>` | Offline generator that writes one mode-`0600` (`O_CREAT \| O_EXCL`) signing key (plus public JWKS summary), 32-byte base64url DPoP nonce key, or SHA-256 token verifier. Refuses overwriting existing files. | `0` on success, `1` on failure |
| `persica hash-password [--memory-kib <19456..65536>] [--time-cost <2..16>] [--parallelism <1..8>] [--out <path>]` | Offline Argon2id hasher that reads a password from standard input into a zeroizing buffer (never a command-line option) and emits a core-validated PHC verifier to standard output or a mode-`0600` `--out` file. | `0` on success, `1` on failure |
| `persica reconcile --file <path> --admin-url <https://...> --admin-token-file <path> [--ca-bundle <path>] [--prune]` | [Reconcile desired registrations](#declarative-reconciliation) over the administrative API and print JSON counts of created, updated, and deleted entries. | `0` on success, `1` on failure |
| `persica probe --url https://<name>:<port>/readyz --ca-bundle <path>` | Checks `/readyz` or `/healthz` on `127.0.0.1` using TLS 1.3 and HTTP/2. The URL host supplies the certificate identity and HTTP authority. The port is required. The exchange has a 2-second timeout and a 4096-byte response limit. | `0` for HTTP `200`, `1` on failure |
| `persica --help` | Prints usage text, subcommands, and options to standard output and exits without reading configuration. | `0` |
| `persica --version` | Prints `persica <version>` to standard output and exits without reading configuration. | `0` |

## Declarative Reconciliation

`persica reconcile` validates the TOML file and its private verifier files before writing. It sends authenticated requests over TLS 1.3 and HTTP/2 to the administrative API. It requires no database credentials.

Without `--prune`, the reconciler creates or updates the listed entries and leaves all others unchanged. With `--prune`, each top-level collection controls its own deletion scope.

| State file entry | Effect with `--prune` |
| --- | --- |
| Omitted collection | Preserve every entry of this kind. |
| One or more `[[clients]]`, `[[principals]]`, or `[[trusted_issuers]]` tables | Keep the listed identifiers and delete unlisted entries of that kind. |
| Explicit empty list, such as `clients = []` at the top level | Request deletion of every entry of that kind. |

The reconciler inventories the managed collections before pruning. Each new principal needs a verifier file. Updating the same subject without a verifier preserves its password and enrolled factors. The reconciler applies trusted issuers, clients, and principals before it deletes stale clients, trusted issuers, and principals. A failed write prevents pruning.

Each request commits independently. If a later request fails, earlier changes persist. Run one reconciler at a time and pause other administrative writes during pruning. Resolve name or issuer URL conflicts explicitly before changing an identifier. Deleting a principal removes its credentials and factors.

## Startup and Migration Log Records

The binary emits structured JSON diagnostic records to standard output. Every security decision in `carozo` returns an `AuditTrail` value that request handlers emit through this structured JSON subscriber.

When `persica serve` finishes startup and binds its socket, it writes one `"listening"` JSON record containing the following fields:

| Field | Example value | Meaning |
| --- | --- | --- |
| `address` | `"127.0.0.1:8080"` | Actual bound public local socket address (resolves port `0` when configured). |
| `admin_address` | `"127.0.0.1:8443"` | Actual bound administrative local socket address (present only when `[admin]` is configured). |
| `admin_grpc` | `false` or `true` | Reports whether opt-in unary administrative gRPC is enabled on the `[admin]` listener (present only when `[admin]` is configured). |
| `mtls_address` | `"127.0.0.1:8444"` or `""` | Actual bound dedicated mutual TLS local socket address when `[mtls]` is configured; empty string when omitted. |
| `issuer` | `"https://127.0.0.1:8080"` | Configured deployment issuer identifier. |
| `key` | `"es256-fixture"` | Active signing key identifier after joining the current publication. |
| `clients` | `1` | Count of registered clients loaded from `[[clients]]`. |
| `accounts` | `1` | Count of registered principals loaded from `[[principals.accounts]]`. |
| `store` | `"memory"` or `"postgres"` | Active persistence backend for runtime state, entities, and audit records. |
| `alpn` | `"h2"` | Application protocol negotiated by the TLS listeners. |
| `tls` | `"TLSv1.3"` | Transport security protocol version enforced by the listeners. |
| `tls_mode` | `"files"`, `"internal"`, or `"acme"` | Active `[tls]` provisioning mode. |
| `ca_certificate` | `"/var/lib/persica/tls/ca-cert.pem"` or `""` | Path to the exported local Root CA certificate when `tls.mode = "internal"`; empty string in other modes. |

When `persica migrate` completes, it writes one `"migrated"` JSON record containing the following fields:

| Field | Example value | Meaning |
| --- | --- | --- |
| `issuer` | `"https://127.0.0.1:8080"` | Deployment issuer bound in the single-row `instance` table. |
| `schema_version` | `13` | Highest applied embedded schema version recorded in `instance`. |
| `newly_applied` | `13`, `1`, or `0` | Count of embedded migrations applied during this run (`0` when already up to date). |
| `total_migrations` | `13` | Total embedded migrations compiled into this binary. |

When `persica serve` finishes graceful shutdown after `SIGINT` or `SIGTERM`, it writes one `"stopped"` JSON record carrying `address`. When a Unix `SIGHUP` reloads `[keys]`, `[tls]`, `[admin]`, and `[mtls]` successfully, the process writes `"reloaded signing keys"` (`kid` and `alg`), `"reloaded transport certificate"` (`fingerprint` and `not_after_ms`), `"reloaded administrative token verifier"` (persisting `admin_token_verifier_reloaded`), and `"reloaded mutual TLS trust bundles"` (persisting `mtls_trust_bundles_reloaded`). Any refused reload preserves the previous valid signing key ring, transport certificate, administrative token verifier, or mutual TLS trust bundles and logs a warning.

## Configuration File Schema

Configuration lives in one TOML document read once at startup. Every table rejects unknown fields so that a mistyped key causes a startup refusal instead of silently applying a default. The deployment serves a root `https` issuer only: `server.issuer` must use the `https` scheme and carry either an empty path or `/`.

A minimal server configuration requires only four TOML tables to boot:

- **`[server]`:** Sets the public listener socket (`server.listen`) and root `https` issuer (`server.issuer`).
- **`[policy]`:** Sets core lifetimes for access tokens, refresh tokens, authorization codes, and ID tokens.
- **`[keys]`:** Sets the signing key directory (`keys.directory`) and active signing key identifier (`keys.active`).
- **`[tls]`:** Selects the TLS 1.3 provisioning mode (`files`, `internal`, or `acme`) and provides mode-specific certificate or storage paths.
- **Optional sections:** Every other section (`[[clients]]`, `[principals]`, `[passwords]`, `[cors]`, `[lockout]`, `[rate_limit]`, `[store]`, `[admin]`, `[branding]`, `[telemetry]`, `[webauthn]`, `[dpop]`, `[mtls]`, `[federation]`, `[[trusted_issuers]]`, and `[cimd]`) is optional and uses safe defaults or remains disabled until configured.

Review [config/example.toml](../../config/example.toml), [config/passkey.example.toml](../../config/passkey.example.toml), [config/services-dpop.example.toml](../../config/services-dpop.example.toml), [config/postgres.example.toml](../../config/postgres.example.toml), and [examples/mcp-agent-client/resource-as.example.toml](../../examples/mcp-agent-client/resource-as.example.toml) for complete example layouts.

### Core Server, Policy, Signing Keys, and TLS

Configure these four required tables in every deployment to bind the HTTPS listener, define token lifetimes, load signing keys, and provision TLS 1.3 certificates.

| Field | Type | Default value | Permitted values and meaning |
| --- | --- | --- | --- |
| `server.listen` | String | Required | Socket address (`IP:port`) bound by the public listener. Port `0` lets the operating system assign an ephemeral port. |
| `server.max_connections` | Integer | `1024` | Optional maximum concurrent TLS connections admitted by the public listener (`1` to `16384`). Excess connections close before the handshake. |
| `server.issuer` | String | Required | Absolute `https` URL with empty path or `/`, and without userinfo, query, or fragment. Stored byte for byte. |
| `server.entropy` | String | `"system"` | `"system"` (operating system `getrandom`) or `"counter"` (predictable test counter). Source for minted session identifiers, parked handles, authorization codes, and grant identifiers. |
| `server.accept_counter_entropy` | Boolean | `false` | Acknowledges that `server.entropy = "counter"` produces predictable tokens. Startup refuses `"counter"` when this field is `false`. |
| `policy.access_token_lifetime_seconds` | Integer | Required | Positive integer count of seconds for access token lifetime. |
| `policy.refresh_token_lifetime_seconds` | Integer | Required | Positive integer count of seconds for refresh token lifetime. |
| `policy.authorization_code_lifetime_seconds` | Integer | Required | Positive integer count of seconds for authorization code lifetime. |
| `policy.id_token_lifetime_seconds` | Integer | Required | Positive integer count of seconds for identifier token lifetime. |
| `policy.parked_request_lifetime_seconds` | Integer | `300` | Optional positive count of seconds that a parked authorization request remains valid between start and consent completion. |
| `policy.session_lifetime_seconds` | Integer | `policy.refresh_token_lifetime_seconds` | Optional positive count of seconds for an authenticated interactive session lifetime. |
| `policy.par_request_lifetime_seconds` | Integer | `60` | Optional lifetime in seconds for pushed authorization request (`request_uri`) handles (`5` to `600`). |
| `policy.require_pushed_authorization_requests` | Boolean | `false` | When `true`, requires a pushed `request_uri` for every client on both authorization request methods and advertises `true` in discovery metadata. |
| `keys.directory` | String | Required | Non-empty path to the directory holding one PEM key file per key identifier. |
| `keys.active` | String | Required | Key identifier (`1` to `64` characters from `A-Z`, `a-z`, `0-9`, `.`, `_`, `-`). Selects the initial signer for an empty store and proposes the signer on `SIGHUP`. The file `<directory>/<active>.pem` contains unencrypted PKCS#8 P-256, Ed25519, P-384, or RFC 9881 `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`. |
| `keys.verify_only` | Array of strings | Empty array | Up to 16 distinct secondary keys for bootstrap and `SIGHUP`. Omit `keys.active` from the array. PostgreSQL treats the initial secondary keys as staged. |
| `keys.accept_fixture_key` | Boolean | `false` | Accepts the committed signing fixture thumbprint and waives the file-mode rule for that fixture key alone. |
| `tls.mode` | String | `"files"` | Closed TLS provisioning mode over `persica-tls`: `"files"` (operator-managed PEM files), `"internal"` (embedded local Root CA and auto-renewing leaves), or `"acme"` (RFC 8555 ACME with `TLS-ALPN-01` and RFC 9773 ARI). Each mode accepts only its own fields. |
| `tls.certificate` | String | Required in `"files"` | Non-empty path to a PEM certificate chain, ordered leaf certificate first (`mode = "files"` only). |
| `tls.key` | String | Required in `"files"` | Non-empty path to the unencrypted PKCS#8 `P-256`, `P-384`, or `Ed25519` private key matching the leaf certificate (`mode = "files"` only). |
| `tls.accept_fixture_key` | Boolean | `false` | Accepts the committed transport fixture thumbprint and waives the file-mode rule for that fixture key alone (`mode = "files"` only). |
| `tls.reload_interval_seconds` | Integer | Absent (disabled) | Optional polling interval in seconds (`1` to `86400`) for automatic file-mtime TLS reloads without `SIGHUP` (`mode = "files"` only). |
| `tls.storage_dir` | String | Required in `"internal"` and single-node `"acme"` | Non-empty path to a mode-`0700` directory holding local PKI (`ca-cert.pem`, `ca-key.pem`, `leaf-cert.pem`, `leaf-key.pem`) or single-node ACME state (`[store]` absent). Refused when `mode = "acme"` is combined with `[store]`. |
| `tls.leaf_lifetime_seconds` | Integer | `604800` (7 days) | Validity duration in seconds (`60` to `7776000`) for embedded internal PKI leaf certificates (`mode = "internal"` only). Renews automatically after two thirds of leaf lifetime. |
| `tls.key_type` | String | `"p256"` | Asymmetric leaf key algorithm for `"internal"` and `"acme"` modes: `"p256"` or `"p384"`. |
| `tls.directory_url` | String | Required in `"acme"` | Validated `https://` ACME directory URL (no userinfo, query, or fragment; up to 2,048 bytes). Pins all directory endpoints and `Location` headers to this exact origin and refuses HTTP `3xx` redirects. |
| `tls.contact_email` | String | Absent | Optional contact email registered on the ACME account as `mailto:<email>` (`mode = "acme"` only). |
| `tls.ca_bundle` | String | Built-in `webpki-roots` | Optional path to a PEM CA bundle overriding built-in Mozilla WebPKI roots for outbound ACME HTTPS verification (`mode = "acme"` only). |
| `tls.storage_key_file` | String | Required in `"acme"` with `[store]` | Path to a mode-`0600` 43-character canonical base64url 32-byte master key encrypting PostgreSQL ACME private keys (`AES-256-GCM` + `HKDF-SHA256`). Required when `mode = "acme"` and `[store]` are both set; refused when `[store]` is absent. |
| `tls.accept_terms_of_service` | Boolean | Required (`true`) in `"acme"` | Explicit acknowledgement of the ACME server terms of service. Startup refuses `mode = "acme"` unless this field is `true`. |
| `tls.poll_interval_seconds` | Integer | `300` | Polling interval in seconds (`1` to `86400`) for ACME renewal checks and PostgreSQL HA follower certificate synchronization (`mode = "acme"` only). |

### Clients, Principals, Passwords, and Traffic Guards

Configure these optional tables to register static OAuth clients and principal accounts, tune Argon2id parity costs, allow browser CORS origins, and guard sign-in and request rates.

| Field | Type | Default value | Permitted values and meaning |
| --- | --- | --- | --- |
| `clients` | Array of tables | Empty array | Zero or more registered OAuth clients. Duplicate client identifiers refuse startup. |
| `clients.identifier` | String | Required in entry | 1 to 64 characters from the RFC 3986 section 2.3 unreserved set. |
| `clients.client_type` | String | Required in entry | `"native"` or `"web"`. A `"web"` client cannot register a cleartext `http` redirect URI. |
| `clients.redirect_uris` | Array of strings | Required if `authorization_code` enabled | 1 to 16 absolute URIs without fragment or userinfo (optional when `grant_types` omits `authorization_code`). Matches byte for byte, ignoring only the port on loopback redirects for `"native"` clients. |
| `clients.post_logout_redirect_uris` | Array of strings | Absent | Optional list of 1 to 16 registered post-logout redirect URIs permitted at `/oauth2/session/end` under the same client-type rules as `redirect_uris`. |
| `clients.scopes` | Array of strings | Required in entry | One or more case-sensitive scope tokens. These tokens form the default set when the client omits both `scope` and `authorization_details`. |
| `clients.audience` | Array of strings | Required in entry | One or more absolute URIs carried in the `aud` claim of issued access tokens. |
| `clients.grant_types` | Array of strings | `["authorization_code", "refresh_token"]` | Optional non-empty list of permitted grant types from `"authorization_code"`, `"refresh_token"`, `"client_credentials"`, `"urn:ietf:params:oauth:grant-type:token-exchange"`, and `"urn:ietf:params:oauth:grant-type:jwt-bearer"`. |
| `clients.access_token_lifetime_seconds` | Integer | Deployment policy | Optional positive count of seconds overriding `policy.access_token_lifetime_seconds` for this client alone. |
| `clients.secret_verifier` | String | Absent | Optional path to a mode-`0600` file holding one canonical `sha256$<43-char base64url>` client secret verifier for HTTP Basic authentication. Mutually exclusive with every other client authentication method. |
| `clients.jwks_file` | String | Absent | Optional path to a public JWKS file (`<= 49,152` bytes, 1 to 8 `ES256`, `Ed25519`, `ES384`, or RFC 9964 `ML-DSA` `AKP` keys with unique `kid`, optional integer `nbf < exp`, zero private members) for `private_key_jwt`. Mutually exclusive with every other client authentication method. |
| `clients.accept_fixture_secret` | Boolean | `false` | Accepts the committed confidential client fixture verifier (`fixtures/credentials/sample-confidential.sha256`) and waives the mode rule for that exact fixture alone. Requires `clients.secret_verifier`. |
| `clients.issue_refresh_tokens` | Boolean | `true` | Controls whether authorization-code exchanges issue rotating refresh tokens for this client. |
| `clients.introspect_audiences` | Array of strings | Absent (own `client_id` only) | Optional non-empty list of absolute audience URIs that this confidential client (`secret_verifier`, `jwks_file`, `tls_client_auth`, or `self_signed_tls_client_auth`) is authorized to introspect at `/oauth2/introspect`. |
| `clients.require_pushed_authorization_requests` | Boolean | `false` | When `true`, requires this client to submit authorization requests through `POST /oauth2/par`. |
| `clients.dpop_bound_access_tokens` | Boolean | `false` | When `true`, requires a valid `DPoP` proof header at `/oauth2/token` and binds issued access tokens via `cnf.jkt`. Mutually exclusive with `clients.tls_client_certificate_bound_access_tokens`. |
| `clients.tls_client_certificate_bound_access_tokens` | Boolean | `false` | When `true`, requires a verified client certificate on `[mtls]` and binds issued access tokens via RFC 8705 `cnf.x5t#S256`. Mutually exclusive with `clients.dpop_bound_access_tokens`. |
| `clients.tls_client_auth_subject_dn` | String | Absent | Optional RFC 4514 certificate subject DN (`1` to `512` bytes) enabling RFC 8705 section 2.1 `tls_client_auth`. At most one `tls_client_auth_*` field can appear, mutually exclusive with all other client authentication methods. |
| `clients.tls_client_auth_san_dns` | String | Absent | Optional DNS Subject Alternative Name (`1` to `512` bytes) for `tls_client_auth`. |
| `clients.tls_client_auth_san_uri` | String | Absent | Optional URI Subject Alternative Name (including `spiffe://<trust-domain>/<path>` URIs up to `2,048` bytes) for `tls_client_auth`. |
| `clients.tls_client_auth_san_ip` | String | Absent | Optional IPv4 or IPv6 address Subject Alternative Name for `tls_client_auth`. |
| `clients.tls_client_auth_san_email` | String | Absent | Optional email Subject Alternative Name (`1` to `512` bytes) for `tls_client_auth`. |
| `clients.mtls_cert_thumbprints` | Array of strings | Absent | Optional list of `1` to `8` canonical 43-character unpadded base64url SHA-256 leaf DER thumbprints (`x5t#S256`) enabling RFC 8705 section 2.2 `self_signed_tls_client_auth`. |
| `clients.federated_issuer_id` | String | Absent | Optional registered `TrustedIssuerId` binding a secretless `federated_jwt` workload client. Requires `clients.federated_subject_match`; supports only `jwt-bearer` and `token-exchange` grants. |
| `clients.federated_subject_match` | Table | Absent | Optional `{ kind = "exact" \| "prefix" \| "any", value = "..." }` rule paired with `clients.federated_issuer_id`. `value` (`1` to `256` visible ASCII bytes) is required for `"exact"` and `"prefix"`, and forbidden for `"any"`. |
| `clients.status` | String | `"active"` | Operational client lifecycle status: `"active"` or `"suspended"`. Suspended clients fail closed on every protocol endpoint. |
| `clients.expires_at_ms` | Integer | Absent | Optional positive Unix epoch millisecond instant after which (`now >= expires_at_ms`) the ephemeral client fails closed and emits `client_expired_rejected`. |
| `clients.owner_contact` | String | Absent | Optional operational owner contact string (`1` to `128` printable ASCII bytes). |
| `clients.max_token_lifetime_seconds` | Integer | Absent | Optional hard ceiling in seconds bounding access token lifetimes issued to this client. |
| `clients.tokens_per_minute` | Integer | Absent | Optional post-authentication per-replica token quota (`1` to `60000` per 60-second window) enforced via process-local `MemoryQuotaLimiter`. Supported only for authenticated clients (confidential or `federated_jwt`); rejected for public clients. |
| `clients.authorization_details_types` | Array of strings | Empty array | Optional list of up to `32` unique RFC 9396 `authorization_details` `type` identifiers (`1` to `128` visible ASCII bytes each). Requests naming any unlisted type fail closed with `invalid_authorization_details`. |
| `clients.delegation_policy` | Table | Required if `token-exchange` enabled | RFC 8693 delegation-only policy with `allow_local_subject_tokens` (default `false`), `allowed_subject_issuers` (up to `16` `TrustedIssuerId` values), `max_actor_depth` (`1` to `4`, default `1`), optional `max_token_lifetime_seconds`, optional `allowed_target_audiences` (subset of `clients.audience`), and optional `id_jag_targets` (up to `16` entries). |
| `clients.delegation_policy.id_jag_targets` | Array of tables | Empty array | Target Resource Authorization Server policies for Leg 1 ID-JAG issuance (`requested_token_type = "urn:ietf:params:oauth:token-type:id-jag"`). Each entry requires `target_issuer` (`https://` `ExternalIssuerUrl`), `allowed_resources` (`Audience` URIs), and `allowed_scopes`, plus optional `target_client_id` (`ClientId` or `ClientMetadataUrl`) and `max_lifetime_seconds` (`1` to `300`, default `300`). |
| `principals.accept_fixture_credential` | Boolean | `false` | Accepts the committed fixture verifier (`fixtures/credentials/demo.phc`) and waives the mode rule for that exact fixture verifier alone. Non-fixture verifiers at mode `0600` load even when `false`. |
| `principals.accounts` | Array of tables | Empty array | Zero or more principals permitted to sign in. Duplicate subjects or duplicate names refuse startup. |
| `principals.accounts.subject` | String | Required in entry | 1 to 64 characters from the unreserved set. Carried as the token `sub` claim. |
| `principals.accounts.name` | String | Required in entry | 1 to 64 printable ASCII characters from `!` to `~`. Compared byte for byte at sign-in. |
| `principals.accounts.verifier` | String | Required in entry | Non-empty path to a file holding one Argon2id PHC verifier string. Must use mode `0600` unless it is the exact committed fixture verifier with `principals.accept_fixture_credential = true`. |
| `principals.accounts.display_name` | String | Absent | Optional OpenID Connect `name` claim (`1` to `128` characters, no control bytes) returned by `/oauth2/userinfo` for `profile` scope. |
| `principals.accounts.email` | String | Absent | Optional OpenID Connect `email` claim (`1` to `254` visible ASCII characters containing one `@`) returned by `/oauth2/userinfo` for `email` scope. |
| `principals.accounts.email_verified` | Boolean | Absent | Optional OpenID Connect `email_verified` boolean claim returned alongside `email` for `email` scope. |
| `passwords` | Table | Optional floor defaults | Optional Argon2id cost parity table matching unknown-account dummy verification to real verifier parameters. |
| `passwords.argon2_memory_kib` | Integer | `19456` | Argon2id memory cost in kibibytes (`19456` to `65536`) applied to unknown-account dummy verifications. |
| `passwords.argon2_time_cost` | Integer | `2` | Argon2id pass count (`2` to `16`) applied to unknown-account dummy verifications. |
| `passwords.argon2_parallelism` | Integer | `1` | Argon2id lane count (`1` to `8`) applied to unknown-account dummy verifications. |
| `cors` | Table | Absent (no origins) | Optional CORS allowlist governing cross-origin reads on the token, revocation, UserInfo, discovery, and key set routes. |
| `cors.origins` | Array of strings | Required in table | One or more exact browser origins (`http://` or `https://`, host, optional port; no path, query, fragment, or userinfo). Stored canonically; duplicates refuse startup. |
| `lockout` | Table | Optional defaults | Optional sign-in attempt lockout policy applied across memory and PostgreSQL stores. |
| `lockout.max_attempts` | Integer | `5` | Failed sign-in attempts within `window_seconds` before locking out the submitted name (`1` to `1000`). |
| `lockout.window_seconds` | Integer | `60` | Fixed attempt counting window in seconds (`1` to `86400`). |
| `lockout.lockout_seconds` | Integer | `300` | Cooldown duration in seconds after reaching `max_attempts` (`1` to `86400`). |
| `rate_limit` | Table | Optional defaults | Optional bounded per-peer-IP HTTP request rate limiting keyed strictly by socket `IpAddr`. |
| `rate_limit.public_requests_per_minute` | Integer | `600` | Maximum non-cached requests per minute per peer IP on the public listener (`1` to `100000`). |
| `rate_limit.admin_requests_per_minute` | Integer | `120` | Maximum requests per minute per peer IP on the `[admin]` listener (`1` to `100000`). |

### Durable Storage, Administration, Branding, and Observability

Configure these optional tables to enable PostgreSQL persistence, isolate the administrative REST, gRPC, and Prometheus surface, customize end-user HTML styling, or export OpenTelemetry traces.

| Field | Type | Default value | Permitted values and meaning |
| --- | --- | --- | --- |
| `store` | Table | Absent (in-memory) | Optional PostgreSQL persistence configuration. Inline connection strings in TOML are refused. |
| `store.url_file` | String | Optional (exclusive) | Path to a mode-`0600` (or `0400`) file containing the PostgreSQL connection URI. Mutually exclusive with `store.url_env`; no mode waiver exists. |
| `store.url_env` | String | Optional (exclusive) | ASCII environment variable name (up to 128 bytes, for example `PERSICA_DATABASE_URL`) holding the PostgreSQL connection URI. Mutually exclusive with `store.url_file`. |
| `store.max_connections` | Integer | `16` | Maximum PostgreSQL pool connections (`1` to `256`). |
| `store.acquire_timeout_seconds` | Integer | `5` | Maximum seconds to wait for a pooled connection (`1` to `300`). |
| `store.idle_timeout_seconds` | Integer | `300` | Seconds before an idle pooled connection closes (`1` to `86400`). |
| `store.statement_timeout_seconds` | Integer | `5` | Per-connection PostgreSQL `statement_timeout` limit in seconds (`1` to `300`). |
| `store.allow_insecure_tcp` | Boolean | `false` | Explicitly permits non-loopback cleartext TCP PostgreSQL connection URIs (for example, inside an encrypted service mesh). Unix domain sockets and loopback hosts (`127.0.0.0/8`, `::1`, `localhost`) are always permitted. |
| `admin` | Table | Absent (disabled) | Optional isolated TLS 1.3 and HTTP/2 listener serving `/admin/v1/*`, `/metrics`, and optional unary gRPC. |
| `admin.listen` | String | Required in table | Socket address (`IP:port`) bound by the administrative listener. Must differ from `server.listen` when both use non-zero ports. |
| `admin.token_verifier` | String | Required in table | Path to a mode-`0600` file holding one canonical `sha256$<43-char base64url>` administrative bearer token verifier. |
| `admin.accept_fixture_token` | Boolean | `false` | Accepts the committed development admin token fixture (`fixtures/credentials/admin-token.sha256`) and waives the file-mode rule for that exact fixture alone. |
| `admin.grpc_enabled` | Boolean | `false` | Enables opt-in unary gRPC (`persica.admin.v1.AdminService` and `grpc.health.v1.Health/Check`) multiplexed on `admin.listen`. Keeps gRPC disabled until explicitly set to `true`. |
| `branding` | Table | Optional defaults | Optional interactive HTML page title and static CSS override configuration. |
| `branding.title` | String | Absent | Optional `1` to `128` bytes of printable UTF-8 without ASCII control characters. Rendered HTML-escaped in page `<title>` elements. |
| `branding.override_css` | String | Absent | Optional path to a regular UTF-8 CSS file (`<= 32,768` bytes) served at `GET /assets/override.css` after `/assets/persica.css` to override light and dark `--p-*` tokens without `!important`. Refuses control bytes (other than tab, newline, and carriage return), backslash (`\`) escapes, and case-insensitive `@import`, `url(`, `image-set(`, `expression(`, and `</style`. |
| `telemetry` | Table | Absent (disabled) | Optional zero-dependency bounded OpenTelemetry OTLP trace exporter (`grpc` or `http`). |
| `telemetry.otlp_endpoint` | String | Required in table | Validated `https://` or `http://` OTLP collector URL (up to `2,048` bytes; no userinfo, whitespace, control bytes, query, or fragment). Non-loopback `http://` hosts are refused unless `allow_insecure_http = true`. |
| `telemetry.protocol` | String | `"grpc"` | OTLP wire transport over HTTP/2: `"grpc"` (`POST /opentelemetry.proto.collector.trace.v1.TraceService/Export`) or `"http"` (`POST /v1/traces` with `application/x-protobuf`). |
| `telemetry.service_name` | String | `"persica"` | OpenTelemetry `service.name` resource attribute (`1` to `128` bytes of printable UTF-8 without ASCII control characters). |
| `telemetry.ca_bundle` | String | Built-in `webpki-roots` | Optional PEM CA certificate bundle path overriding Mozilla WebPKI roots when verifying `https://` OTLP collectors. |
| `telemetry.authorization_header_file` | String | Absent | Optional path to a mode-`0600` or mode-`0400` file holding the outbound `Authorization` header value, zeroized on drop and never logged. |
| `telemetry.export_interval_seconds` | Integer | `5` | Bounded batch flush interval in seconds (`1` to `60`). |
| `telemetry.max_queue_size` | Integer | `2048` | Bounded in-memory span channel capacity (`64` to `8192`). Excess spans drop non-blockingly and increment `persica_telemetry_dropped_spans_total`. |
| `telemetry.allow_insecure_http` | Boolean | `false` | Explicitly permits non-loopback cleartext `http://` OTLP endpoints when `true`. Loopback `http://` endpoints remain permitted by default. |

### MFA, Proof-of-Possession, Workloads, and MCP

Configure these optional tables to enable WebAuthn passkeys, tune DPoP nonce rotation, expose a dedicated mutual TLS listener, federate external identity providers, or resolve dynamic Client ID Metadata Documents.

| Field | Type | Default value | Permitted values and meaning |
| --- | --- | --- | --- |
| `webauthn` | Table | Absent (disabled) | Optional WebAuthn Relying Party policy enabling `/oauth2/webauthn/*` resident passkey routes and `GET /assets/webauthn.js` (`404` when absent). See [config/passkey.example.toml](../../config/passkey.example.toml). |
| `webauthn.rp_id` | String | Required in table | Lowercase DNS domain name (`1` to `253` bytes, labels `1` to `63` bytes) or `localhost`. Rejects bare IPv4 and IPv6 literals, ports, paths, uppercase letters, and whitespace. |
| `webauthn.rp_name` | String | Required in table | Non-empty printable UTF-8 Relying Party display name of at most 128 bytes containing no control characters. |
| `webauthn.allowed_origins` | Array of strings | Required in table | 1 to 16 unique exact lowercase `https://` origins (no path, query, fragment, trailing slash, or bare IP literal) whose host equals `webauthn.rp_id` or a subdomain of `webauthn.rp_id`. |
| `dpop` | Table | Optional defaults | Optional RFC 9449 DPoP nonce rotation and secret configuration. |
| `dpop.require_nonce` | Boolean | `true` | Requires a fresh surface-matched `DPoP-Nonce` whenever a DPoP proof is presented or required; Bearer-only flows remain unaffected. |
| `dpop.nonce_lifetime_seconds` | Integer | `120` | Validity window in seconds for stateless HMAC-SHA256 `DPoP-Nonce` tokens (`20` to `3600`; bucket width is half this value). |
| `dpop.nonce_secret` | String | Ephemeral OS entropy | Optional path to a mode-`0600` file holding a 43-character canonical base64url 32-byte HMAC key shared across stateless PostgreSQL replicas. |
| `dpop.accept_fixture_nonce_secret` | Boolean | `false` | Accepts the committed development fixture (`fixtures/credentials/dpop-nonce.key`) and waives mode `0600` for that exact fixture alone. Requires `dpop.nonce_secret`. |
| `mtls` | Table | Absent (disabled) | Optional dedicated RFC 8705 mutual TLS 1.3 and HTTP/2 listener (`MtlsServer`). Keeps `[server].listen` free of client-certificate handshake prompts. |
| `mtls.listen` | String | Required in table | Socket address (`IP:port`) bound by the mutual TLS listener. Must differ from `server.listen` and `admin.listen`. |
| `mtls.public_url` | String | Required in table | Root `https://` base URL (empty path or `/`, no userinfo, query, or fragment) advertised via `mtls_endpoint_aliases`. |
| `mtls.max_connections` | Integer | `server.max_connections` | Optional maximum concurrent TLS connections admitted on `mtls.listen` (`1` to `16384`). |
| `mtls.client_ca_certs` | Array of strings | Empty array | Optional PEM CA bundle paths trusted for PKI `tls_client_auth` chains. |
| `mtls.spiffe_trust_bundles` | Table | Empty table | Optional map of lowercase SPIFFE trust domain (`1` to `255` bytes from `[a-z0-9._-]`) to PEM CA bundle path enforcing strict per-domain X.509-SVID verification. |
| `mtls.allow_self_signed` | Boolean | `false` | Enables RFC 8705 section 2.2 `self_signed_tls_client_auth` leaf verification on `mtls.listen` while enforcing TLS 1.3 `CertificateVerify`, leaf size, non-CA, validity window, and EKU checks. |
| `mtls.reload_interval_seconds` | Integer | Absent (disabled) | Optional polling interval (`1` to `86400` seconds) for automatic file-fingerprint mutual TLS trust-bundle reloads across every `tls.mode`. Trust bundles also reload live on `SIGHUP` (re-reading CA paths, SPIFFE trust domains, and `allow_self_signed`) and via `POST /admin/v1/tls/reload` or gRPC `ReloadTlsCertificate`. |
| `federation` | Table | Optional defaults | Optional outbound external JWKS client and cache settings (`CachedExternalKeyDirectory` over `outbound_http`). |
| `federation.jwks_ca_bundle` | String | Built-in `webpki-roots` | Optional PEM CA bundle path trusted in addition to built-in Mozilla WebPKI roots for outbound external JWKS HTTPS fetches. |
| `federation.allow_private_jwks_for_tests` | Boolean | `false` | Test-only opt-in permitting non-global IP destinations on outbound JWKS fetches. Must remain `false` in production so SSRF guards block loopback, RFC 1918, cloud metadata, and private IPv6 ranges. |
| `federation.jwks_refresh_cooldown_seconds` | Integer | `30` | Minimum per-issuer cooldown in seconds (`1` to `3600`) between unknown-`kid` forced JWKS refreshes. |
| `federation.allow_http1_fallback` | Boolean | `false` | Permits single-use hardened HTTP/1.1 fallback over TLS 1.3 when an external JWKS host negotiates `http/1.1` or omits ALPN. Keeps `h2` preferred and preserves all SSRF, redirect-refusal, and body-cap checks. |
| `trusted_issuers` | Array of tables | Empty array | Zero or more external federated OIDC identity provider policies. Duplicate `id` or `issuer_url` values refuse startup. |
| `trusted_issuers.id` | String | Required in entry | Unique policy identifier (`1` to `64` unreserved RFC 3986 ASCII bytes). |
| `trusted_issuers.issuer_url` | String | Required in entry | Exact external `https://` `iss` URL (up to `512` bytes, no userinfo, query, or fragment) verified byte for byte against incoming assertions. |
| `trusted_issuers.jwks_uri` | String | Exclusive key source | Remote `https://` JWKS endpoint URL (up to `512` bytes, no userinfo or fragment) fetched through SSRF-pinned `outbound_http`. Specify exactly one of `jwks_uri`, `static_jwks`, or `static_jwks_file`. |
| `trusted_issuers.static_jwks` | String | Exclusive key source | Inline public RFC 7517 JWK Set JSON string (`<= 65,536` bytes, `1` to `32` signing keys, up to `64` raw entries) pinned without network fetches. |
| `trusted_issuers.static_jwks_file` | String | Exclusive key source | Filesystem path to a static public RFC 7517 JWK Set JSON file loaded at startup without network fetches. |
| `trusted_issuers.allowed_algorithms` | Array of strings | Required in entry | Non-empty list of up to `8` verify-only asymmetric algorithms: `"ES256"`, `"ES384"`, `"Ed25519"`, `"EdDSA"`, `"RS256"`, `"PS256"`, `"ML-DSA-44"`, `"ML-DSA-65"`, or `"ML-DSA-87"`. |
| `trusted_issuers.accepted_audiences` | Array of strings | Empty array | Optional list of up to `16` additional accepted `aud` strings (`1` to `256` visible ASCII bytes each) alongside `server.issuer` (ignored for ID-JAG assertions, which always require sole `aud == server.issuer`). |
| `trusted_issuers.allowed_grants` | Array of strings | Required in entry | Non-empty list from `"urn:ietf:params:oauth:grant-type:token-exchange"` (`"token_exchange"`), `"urn:ietf:params:oauth:grant-type:jwt-bearer"` (`"jwt_bearer"`), and `"urn:ietf:params:oauth:token-type:id-jag"` (`"id_jag"`). |
| `trusted_issuers.allowed_scopes` | Array of strings | Required in entry | Non-empty list of valid scope tokens bounding tokens exchanged from this issuer. |
| `trusted_issuers.subject_rules` | Array of tables | Required in entry | `1` to `32` linear `{ kind = "exact" \| "prefix" \| "any", value = "..." }` rules matching external `sub` claims. |
| `trusted_issuers.replay_policy` | String | `"enforce_if_jti_present"` | Replay protection mode: `"enforce_if_jti_present"`, `"require_unique_jti"`, or `"single_use_token_digest"`. |
| `trusted_issuers.max_token_age_seconds` | Integer | `3600` | Maximum accepted assertion lifetime (`exp - iat`) in seconds (`1` to `86400`). |
| `trusted_issuers.enabled` | Boolean | `true` | Controls whether assertions from this trusted issuer are accepted. |
| `cimd` | Table | Disabled (`enabled = false`) | Optional Client ID Metadata Document (CIMD) resolution and policy ceilings (`HttpClientMetadataResolver` over `outbound_http`). When absent or `enabled = false`, URL-formatted `client_id` values fail closed with zero network IO. |
| `cimd.enabled` | Boolean | `false` | Enables dynamic resolution of HTTPS `ClientMetadataUrl` identifiers and advertises `client_id_metadata_document_supported: true` in discovery metadata. |
| `cimd.mode` | String | `"allowlist"` | Host trust mode enforced before opening sockets: `"allowlist"` (only `cimd.allowed_hosts`) or `"public"` (any globally routable host not in `cimd.denied_hosts`). |
| `cimd.allowed_hosts` | Array of strings | Empty array | Case-normalized DNS hostnames or IP literals (no scheme, port, or path) permitted when `cimd.mode = "allowlist"`. Required non-empty when enabled in `"allowlist"` mode; refused in `"public"` mode. |
| `cimd.denied_hosts` | Array of strings | Empty array | Case-normalized DNS hostnames or IP literals unconditionally rejected before any fetch in both `"allowlist"` and `"public"` modes. |
| `cimd.allowed_audiences` | Array of strings | Required when `enabled = true` | Non-empty list of absolute resource URIs assigned as the audience ceiling for every dynamic CIMD client. |
| `cimd.allowed_scopes` | Array of strings | Required when `enabled = true` | Non-empty list of valid scope tokens bounding every dynamic CIMD client. |
| `cimd.authorization_details_types` | Array of strings | Empty array | Optional list of up to `32` unique RFC 9396 `authorization_details` `type` identifiers granted to dynamic CIMD clients and merged into discovery `authorization_details_types_supported`. |
| `cimd.require_par` | Boolean | `false` | Requires dynamic CIMD clients to submit authorization requests through `POST /oauth2/par`. |
| `cimd.dpop_bound_access_tokens` | Boolean | `false` | Requires DPoP proofs and binds access tokens via `cnf.jkt` for dynamic CIMD clients. |
| `cimd.allow_public` | Boolean | `true` | Permits dynamic CIMD clients with `token_endpoint_auth_method` omitted or `"none"`. At least one of `allow_public` or `allow_private_key_jwt` must be `true` when `cimd.enabled = true`. |
| `cimd.allow_private_key_jwt` | Boolean | `true` | Permits dynamic CIMD clients with `token_endpoint_auth_method = "private_key_jwt"` and bounded inline public `jwks` (`1` to `8` keys; remote `jwks_uri` is rejected). |
| `cimd.max_token_lifetime_seconds` | Integer | Absent | Optional positive access-token lifetime ceiling in seconds applied to dynamic CIMD clients. |
| `cimd.ca_bundle` | String | Built-in `webpki-roots` | Optional PEM CA bundle path trusted in addition to built-in Mozilla WebPKI roots for outbound CIMD HTTPS fetches. |
| `cimd.allow_loopback_for_tests` | Boolean | `false` | Test-only opt-in permitting non-global IP destinations on outbound CIMD fetches. Must remain `false` in production so SSRF guards block loopback, RFC 1918, cloud metadata, and private IPv6 ranges. |
| `cimd.allow_http1_fallback` | Boolean | `false` | Permits single-use hardened HTTP/1.1 fallback over TLS 1.3 when a CIMD host negotiates `http/1.1` or omits ALPN. Keeps `h2` preferred and preserves all SSRF, redirect-refusal, and body-cap checks. |

## Minted Byte Entropy Sources

The server mints unpredictable byte values through `Entropy`. Core OAuth flows mint session identifiers, parked handles, authorization codes, grant identifiers, per-token `jti` identifiers, 256-bit rotating refresh tokens, and 256-bit PAR `request_uri` handles. Multi-factor ceremonies also mint ceremony challenge identifiers, TOTP shared secrets, single-use recovery codes, and 256-bit WebAuthn challenges.

- **`system` (default):** Draws random bytes from the operating system entropy source via `getrandom`. Every network-reachable deployment must use `system`.
- **`counter`:** Produces deterministic counting bytes for automated tests and isolated local development. An observer can predict the next session identifier and authorization code. Startup refuses `server.entropy = "counter"` unless `server.accept_counter_entropy = true` is also set, and the refusal names both fields.

## Signing Key Startup Refusals

In memory mode, the loader reads `keys.active` and every entry in `keys.verify_only`. With PostgreSQL, the configuration seeds an empty signing ring. Subsequent startups load the active and staged keys from the committed publication, even if the configuration names an older signer. Verification-only keys use public material from PostgreSQL.

The loader reads `<keys.directory>/<kid>.pem` for each required private key. It parses each file as an unencrypted PKCS#8 ECDSA P-256 (`ES256`), `Ed25519`, ECDSA P-384 (`ES384`), or RFC 9881 `ML-DSA` (`ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`, accepting both `seed` and OpenSSL `both` encodings) PEM document. It then checks the open handle file mode and compares the key thumbprint against the committed signing fixture (`4jDhvRcwTVeYWd5Pjua_aIgr9yjSalPtQejD_11TkQM`). Parsing runs before the mode check because the mode waiver applies exclusively to that parsed fixture thumbprint.

Signing key startup failures write a diagnostic to standard error and exit with status `1`.

| Refusal condition | Reported startup message |
| --- | --- |
| The file is absent | Names the file and states that it does not exist. |
| The file cannot be read | Names the file and reports the operating system read error. |
| The mode grants a group or world bit | Names the file, reports the observed octal mode, and gives the `chmod 600` correction. |
| The platform cannot check the mode | States that the mode cannot be checked, that only the committed fixture key is accepted there, and that `keys.accept_fixture_key` accepts that key. |
| A local key differs from the committed publication | Names the identifier and requires a fresh identifier for different key material. |
| The document is malformed | Names the file and states that it is not a valid PKCS#8 PEM document. |
| The key algorithm is unsupported | Names the file and states that the file holds an unsupported key instead of `P-256`, `Ed25519`, `P-384`, or `ML-DSA`. |
| The key is the committed fixture with the opt-in unset | Names the file, prints the fixture thumbprint, and names `keys.accept_fixture_key`. |

## Transport Key Startup Refusals

In `tls.mode = "files"`, the transport loader opens `tls.key` once, parses the PKCS#8 `P-256`, `P-384`, or `Ed25519` key, and checks the open handle mode. It then compares the thumbprint against the committed transport fixture (`FAYBEv_u0khnYEC7FJscaWsiUqEnLevzStDkk4EDCIg`) and verifies that the private key matches the leaf certificate in `tls.certificate`. In `tls.mode = "internal"` and `tls.mode = "acme"`, startup enforces mode-specific field sets, storage mode isolation, and owner-only permissions on generated keys or `tls.storage_key_file`.

| Refusal condition | Reported startup message |
| --- | --- |
| The `[tls]` table or a required field is absent | Names the required field that is missing. |
| A path field is empty | Names the field and states that the value must not be empty. |
| A certificate or key file cannot be read | Names the path and states whether the file is absent or unreadable. |
| The key mode grants a group or world bit | Names the path, reports the mode, and gives the `chmod 600` correction. |
| Type mismatch on `[tls]`, path, or opt-in | Names the field and states the required TOML type. |
| The certificate file holds no certificate | Names the path and states that it holds no certificate. |
| The certificate file cannot be decoded | Names the path and states that the file holds a certificate that cannot be decoded. |
| The leaf certificate is not valid yet | Names the path and reports `not_before_ms` when the current instant precedes `notBefore`. |
| The leaf certificate has expired | Names the path and reports `not_after_ms` when the current instant is at or after `notAfter`. |
| The key document is malformed | Names the path and states that the file is not a valid PKCS#8 PEM document. |
| The key is not a supported TLS leaf key | Names the path and states that the file holds a key that is not a PKCS#8 `P-256`, `P-384`, or `Ed25519` private key. |
| The platform cannot check the mode | States that the mode cannot be checked, that only the committed fixture key is accepted there, and that `tls.accept_fixture_key` accepts that key. |
| The key is the committed transport fixture with the opt-in unset | Prints the fixture thumbprint and names `tls.accept_fixture_key`. |
| The key does not match the leaf certificate | Names the key path and states that its public key differs from the public key of the leaf certificate. |
| Unknown `tls.mode` or cross-mode field mismatch | Names `tls.mode` or the disallowed field and rejects mixing fields across `files`, `internal`, and `acme` modes. |
| `tls.reload_interval_seconds`, `tls.leaf_lifetime_seconds`, or `tls.poll_interval_seconds` outside bounds | Names the field and prints its inclusive minimum and maximum values. |
| `tls.key_type` is not `"p256"` or `"p384"` | Names `tls.key_type` and refuses unsupported values such as `"ed25519"` or `"rsa"`. |
| `tls.directory_url` is not a valid `https://` URL or `tls.accept_terms_of_service` is not `true` | Names the offending ACME field and refuses startup. |
| `tls.mode = "acme"` storage mismatch with `[store]` | Requires `tls.storage_key_file` (mode `0600` 32-byte base64url key) and refuses `tls.storage_dir` when `[store]` is present; requires `tls.storage_dir` and refuses `tls.storage_key_file` when `[store]` is absent. |

## Principal Verifier Startup Refusals

The account loader opens each `principals.accounts[].verifier` file once, checks whether the trimmed content equals the exact committed development fixture verifier, checks the open handle file mode, and parses the Argon2id PHC string through `carozo`. Error messages never print any byte of the verifier string or submitted principal name.

| Refusal condition | Reported startup message |
| --- | --- |
| The verifier file does not exist | Names the path and states that the verifier file does not exist. |
| The verifier file cannot be opened or read as UTF-8 text | Names the path and reports the operating system read error. |
| The verifier file holds the committed fixture with `principals.accept_fixture_credential = false` | Names the path, identifies the committed development fixture credential, and instructs setting `principals.accept_fixture_credential = true` for development or replacing the file. |
| The mode grants a group or world bit | Names the path, reports the octal mode, and instructs running `chmod 600` on the file. |
| The platform cannot report the file mode | Names the path and states that the platform cannot report the mode. |
| The verifier string is malformed or outside Argon2id parameter bounds | Names the path and reports the core verifier validation reason. |
| Duplicate principal subject or duplicate principal name | Names the offending field and states that the subject or name is registered twice. |

## Client Secret Verifier Startup Refusals

When a `[[clients]]` entry specifies `secret_verifier`, the client loader opens the file once, compares its trimmed text against the committed development fixture verifier, checks the open handle mode, and parses the `sha256$<base64url>` digest through `carozo`. Error messages never print any byte of the verifier text.

| Refusal condition | Reported startup message |
| --- | --- |
| `accept_fixture_secret = true` without `secret_verifier` | Names the client field and states that `secret_verifier` is required on the same client entry. |
| `introspect_audiences` without confidential authentication (`secret_verifier`, `jwks_file`, `tls_client_auth`, or `self_signed_tls_client_auth`) | Names `introspect_audiences` and states that confidential client authentication is required on the same client entry. |
| The verifier file does not exist or cannot be read | Names the path and reports the missing or operating system read error. |
| The verifier file holds the committed fixture with `accept_fixture_secret = false` | Names the path, identifies the committed development fixture secret, and instructs setting `accept_fixture_secret = true` or replacing the file. |
| The mode grants a group or world bit | Names the path, reports the octal mode, and instructs running `chmod 600` on the file. |
| The verifier string does not match `sha256$<43-char base64url>` | Names the path and reports the core `ClientSecretError` reason. |

## PostgreSQL Store Startup Refusals

When `[store]` is present in configuration, both `persica serve` and `persica migrate` enforce strict secret-delivery, pool-bound, schema-version, and issuer-isolation checks. No error message ever echoes the database connection URI or password.

| Refusal condition | Reported startup message |
| --- | --- |
| Inline URL or unknown key inside `[store]` | Names the unknown field and lists the accepted `[store]` fields. |
| Neither `store.url_file` nor `store.url_env` is set | Names `store` and instructs specifying either `store.url_file` or `store.url_env`. |
| Both `store.url_file` and `store.url_env` are set | Names `store` and states that the two fields are mutually exclusive. |
| Invalid `store.url_env` variable name | Names `store.url_env` and states the required ASCII identifier rules. |
| Pool size or timeout outside inclusive bounds | Names the field and prints its inclusive minimum and maximum values. |
| `store.url_file` is missing, unreadable, shared mode, or unchecked | Names the file path and reports the missing, unreadable, octal mode (`chmod 600`), or unchecked-platform refusal. No waiver applies. |
| `store.url_env` environment variable is unset | Names `store.url_env` and the missing environment variable name. |
| Loaded connection URL is empty or invalid PostgreSQL URI | Names the source (when empty) or states that the store connection URL is not a valid PostgreSQL connection URI. |
| Connection URL targets a non-loopback TCP host while `store.allow_insecure_tcp = false` | Refuses cleartext remote TCP before opening a socket, recommends a Unix domain socket, loopback mTLS sidecar, or encrypted mesh, and names `store.allow_insecure_tcp = true` without echoing URL, hostname, or credentials. |
| Connection to PostgreSQL fails | Reports a sanitized `sqlx` connection failure without credentials. |
| Empty database or valid older schema on `serve` | Reports the pending migration count and directs the operator to run `persica migrate --config <path>`. |
| Missing issuer binding, inconsistent schema version, or invalid migration history | Both `serve` and `migrate` refuse the database. Verify the backup and binary version. |
| `instance.issuer` differs from `server.issuer` | Prints both the stored issuer and configured `server.issuer`, enforcing one store per trust domain. |
| `persica migrate` invoked without a `[store]` table | States that `migrate` requires a `[store]` table in the configuration file. |

## Administrative Token Startup Refusals

When `[admin]` is present in configuration, the admin token loader opens `admin.token_verifier` once before binding any socket. It compares the trimmed text against the committed development fixture verifier, checks the open handle mode, and parses `AdminTokenHash` through `carozo`. Error messages never print any byte of the verifier text.

| Refusal condition | Reported startup message |
| --- | --- |
| `admin.listen` matches `server.listen` on a non-zero port | States that `admin.listen` must differ from `server.listen` to keep surfaces isolated. |
| The verifier file does not exist or cannot be read | Names the path and reports the missing or operating system read error. |
| The verifier file holds the committed fixture with `admin.accept_fixture_token = false` | Names the path, identifies the committed development fixture admin token, and instructs setting `admin.accept_fixture_token = true` or replacing the file. |
| The mode grants a group or world bit | Names the path, reports the octal mode, and instructs running `chmod 600` on the file. |
| The verifier string does not match `sha256$<43-char base64url>` | Names the path and reports the core `AdminTokenError` reason. |

## WebAuthn Policy Startup Refusals

When `[webauthn]` is present in configuration, startup validates every field through `carozo::WebAuthnPolicy::new` before binding any socket. Refusals name the offending field without echoing raw input strings.

| Refusal condition | Reported startup message |
| --- | --- |
| Unknown key or missing required field inside `[webauthn]` | Names the unknown or missing field (`rp_id`, `rp_name`, or `allowed_origins`). |
| `webauthn.rp_id` is a bare IPv4 or IPv6 literal, uppercase, empty, over 253 bytes, or malformed | Names `webauthn.rp_id` and states that it must be a lowercase domain name or `localhost` without IP literals. |
| `webauthn.rp_name` is empty, exceeds 128 bytes, or carries a control character | Names `webauthn.rp_name` and states that it must be a non-empty printable string of at most 128 bytes. |
| `webauthn.allowed_origins` is empty or exceeds 16 entries | Names `webauthn.allowed_origins` and states that the list must hold between 1 and 16 HTTPS origins. |
| Any entry in `webauthn.allowed_origins` is not an exact lowercase `https://` domain origin or carries a bare IP literal, path, query, fragment, or trailing slash | Names `webauthn.allowed_origins` and states that each origin must be an exact `https://` domain origin. |
| `webauthn.allowed_origins` contains a duplicate origin | Names `webauthn.allowed_origins` and states that the list contains a duplicate origin. |
| Any origin host does not equal `webauthn.rp_id` or a subdomain of `webauthn.rp_id` | Names `webauthn.allowed_origins` and states that each origin host must match `rp_id` or a subdomain of `rp_id`. |

## DPoP Nonce Secret Startup Refusals

When `[dpop].nonce_secret` is configured, startup opens the file once and compares its trimmed content against the committed fixture (`fixtures/credentials/dpop-nonce.key`). It then checks mode `0600` on the open handle and parses the 43-character canonical base64url 32-byte key through `carozo::DpopNonceKey::parse_base64url`.

| Refusal condition | Reported startup message |
| --- | --- |
| `dpop.accept_fixture_nonce_secret = true` without `dpop.nonce_secret` | States that `dpop.nonce_secret` is required when accepting the fixture key. |
| `dpop.nonce_lifetime_seconds` outside `20` to `3600` | Reports the inclusive bounds for `dpop.nonce_lifetime_seconds`. |
| The nonce secret file is missing, unreadable, shared mode, or unchecked | Names the file path and reports the missing, unreadable, octal mode (`chmod 600`), or unchecked-platform refusal. |
| The file holds the committed fixture with `dpop.accept_fixture_nonce_secret = false` | Identifies the committed development fixture key and names `dpop.accept_fixture_nonce_secret`. |
| The file is not a canonical 43-character base64url 32-byte key | Reports the `DpopNonceKeyError::Malformed` reason without echoing any key byte. |

## Branding Startup Refusals

When `[branding]` is present in configuration, startup validates `branding.title` during TOML parsing and loads `branding.override_css` once from disk before binding sockets. No refusal ever echoes raw CSS bytes.

| Refusal condition | Reported startup message |
| --- | --- |
| Unknown key inside `[branding]` | Names the unknown field and lists `title` and `override_css`. |
| `branding.title` is empty, exceeds 128 bytes, or carries an ASCII control character | Names `branding.title` and states the 1-to-128-byte printable UTF-8 rule. |
| `branding.override_css` does not exist, is unreadable, or is not a regular file | Names the configured path and states that the file is missing, unreadable, or not a regular file. |
| `branding.override_css` exceeds 32,768 bytes | Names the configured path and reports the 32,768-byte limit. |
| `branding.override_css` is not valid UTF-8 or contains a forbidden ASCII control byte | Names the configured path and reports the UTF-8 or control-byte refusal. |
| `branding.override_css` contains a backslash (`\`) or `@import`, `url(`, `image-set(`, `expression(`, or `</style` (ASCII case-insensitive) | Names the configured path and reports the backslash-escape refusal or static disallowed construct. |

## Telemetry Startup Refusals

When `[telemetry]` is present in configuration, startup validates every field, parses `telemetry.otlp_endpoint` under the loopback cleartext guard, loads any optional `telemetry.ca_bundle`, and checks owner-only permissions on `telemetry.authorization_header_file` before binding sockets. No refusal ever echoes URL bytes, header values, or certificate contents.

| Refusal condition | Reported startup message |
| --- | --- |
| Unknown key or missing `telemetry.otlp_endpoint` inside `[telemetry]` | Names the unknown or missing field and lists accepted `[telemetry]` fields. |
| `telemetry.otlp_endpoint` is malformed, exceeds 2,048 bytes, or carries userinfo, query, or fragment | Names `telemetry.otlp_endpoint` and states the static URL validation diagnostic. |
| `telemetry.otlp_endpoint` uses `http://` for a non-loopback host while `telemetry.allow_insecure_http = false` | Names `telemetry.otlp_endpoint` and states that cleartext `http://` endpoints are permitted only for loopback hosts unless `telemetry.allow_insecure_http = true`. |
| `telemetry.protocol` is neither `"grpc"` nor `"http"` | Names `telemetry.protocol` and states that the value must be `grpc` or `http`. |
| `telemetry.service_name` is empty, exceeds 128 bytes, or carries a control character | Names `telemetry.service_name` and states the 1-to-128-byte printable UTF-8 rule. |
| `telemetry.export_interval_seconds` or `telemetry.max_queue_size` is outside bounds | Names the field and prints its inclusive bounds (`1` to `60` or `64` to `8192`). |
| `telemetry.ca_bundle` is unreadable or holds no valid PEM certificates | Reports the CA bundle load or PEM parsing failure. |
| `telemetry.authorization_header_file` is missing, unreadable, shared mode, unchecked, empty, or contains illegal HTTP header bytes | Names the configured path and reports the missing, unreadable, octal mode (`chmod 600` or `chmod 400`), unchecked-platform, or invalid-header refusal without echoing secret bytes. |

## Mutual TLS and Federation Startup Refusals

When `[mtls]`, `[federation]`, `[[trusted_issuers]]`, or workload fields inside `[[clients]]` are present, startup validates every cross-field constraint and loads CA bundles and static JWKS files before binding any socket.

| Refusal condition | Reported startup message |
| --- | --- |
| Unknown key or invalid `mtls.listen`, `mtls.public_url`, `mtls.reload_interval_seconds` (outside `1` to `86400`), or `mtls.spiffe_trust_bundles` domain key | Names the offending `[mtls]` field and reports the allowed fields, root `https://` rule, inclusive bounds, or `[a-z0-9._-]` trust-domain rule. |
| `[mtls]` configures zero `client_ca_certs`, zero `spiffe_trust_bundles`, and `allow_self_signed = false`, or any CA bundle PEM file is unreadable, empty, or exceeds 1 MiB | Reports the `MtlsConfigError` diagnostic naming the bundle path or missing trust source. |
| `[federation].jwks_refresh_cooldown_seconds` outside `1` to `3600`, or `federation.jwks_ca_bundle` unreadable or empty | Reports the inclusive bounds or outbound CA bundle load error. |
| `[[trusted_issuers]]` specifies zero or more than one of `jwks_uri`, `static_jwks`, and `static_jwks_file`, or duplicates `id` or `issuer_url` | Names the offending `trusted_issuers` entry and states the exclusive key-source or uniqueness rule. |
| `[[trusted_issuers]]` carries an invalid `https://` URL, unsupported algorithm, invalid `subject_rules`, invalid `replay_policy`, or malformed static JWKS (such as RSA `< 2048` bits, `> 4096` bits, even or weak exponent, `HS*`, `none`, or private JWK members) | Names the offending field and reports the core `ExternalUrlError`, `ExternalKeyError`, or `TrustedIssuerError` reason without echoing untrusted JSON. |
| `[[clients]]` combines multiple authentication methods, sets both `dpop_bound_access_tokens` and `tls_client_certificate_bound_access_tokens`, enables `token-exchange` without `delegation_policy`, configures invalid `authorization_details_types` or `id_jag_targets` (`max_lifetime_seconds` outside `1` to `300`, empty `allowed_scopes`, or more than `16` targets), or sets `federated_issuer_id` without `federated_subject_match` | Names the offending client field and reports the exact `ClientConfigError`, `AuthorizationDetailsError`, `IdJagTargetError`, or conflict rule. |
| `[cimd]` uses an unknown key, sets `mode` outside `"allowlist"` or `"public"`, sets `allowed_hosts` with `mode = "public"`, enables CIMD without `allowed_audiences`, `allowed_scopes`, non-empty `allowed_hosts` (in `"allowlist"` mode), or at least one auth method (`allow_public` or `allow_private_key_jwt`), or specifies an unreadable `ca_bundle` | Names the offending `[cimd]` field and reports the policy, host syntax, or CA bundle load error without echoing untrusted payloads. |
