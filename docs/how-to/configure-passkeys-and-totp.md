# Configuring WebAuthn Passkeys and TOTP Multi-Factor Authentication

This guide shows how to configure, enroll, operate, and roll back WebAuthn resident passkeys and RFC 6238 time-based one-time passwords (TOTP) in `persica`. Use these procedures when principals must sign in with phishing-resistant passkeys or TOTP second factors.

## Prerequisites and Relying Party Origin Rules

Before you enable WebAuthn passkeys and TOTP factors, verify that the following prerequisites exist:

- A TLS 1.3 certificate covering a valid hostname such as `https://localhost:8080` or your production domain. Browsers reject WebAuthn ceremonies when `rp_id` is a bare IP literal such as `127.0.0.1`, while accepting `localhost`. The committed development certificate (`fixtures/tls/dev-certificate.pem`) covers both `127.0.0.1` and `localhost`.
- A live authenticated principal session (`__Host-persica-session` cookie) to access the self-service enrollment routes (`/oauth2/webauthn/enroll` and `/oauth2/totp/enroll`).
- An optional PostgreSQL 18 database initialized with `persica migrate` when enrolled factors and authentication strength must persist across restarts. See [Deploying with PostgreSQL Persistence](deploy-with-postgresql.md) for database setup commands.
- An isolated `[admin]` listener configured with a mode-`0600` Bearer token verifier if operators need to inspect factors, clear lockouts, or reset lost authenticators.

For TOTP storage at rest, `persica` keeps TOTP shared secrets in zeroized memory buffers and stores them in the PostgreSQL `principal_totp` table without application-layer encryption. Passkeys store only public keys, and single-use recovery codes store only domain-separated SHA-256 digests. Protect the PostgreSQL host with network isolation, encrypted disk storage, external TLS transport, and mode-`0600` backup files.

## Configuring WebAuthn and Password Cost Parameters

Review [config/passkey.example.toml](../../config/passkey.example.toml) for a working local configuration using `issuer = "https://localhost:8080"`. Add the optional `[webauthn]` and `[passwords]` tables to your deployment configuration file:

```toml
[server]
listen = "127.0.0.1:8080"
issuer = "https://localhost:8080"

[webauthn]
rp_id = "localhost"
rp_name = "Local Persica Example"
allowed_origins = ["https://localhost:8080"]

[passwords]
argon2_memory_kib = 19456
argon2_time_cost = 2
argon2_parallelism = 1
```

Set `webauthn.rp_id` to a valid registrable domain name or `localhost` matching `server.issuer`, never a bare IP literal. Set `[passwords]` to match the Argon2id parameters of your deployed principal verifiers (`argon2_memory_kib` up to `65536`) so that unknown-account checks spend the same work as real password checks. Consult [Configuration Reference](../reference/configuration.md) for every field constraint and startup refusal.

Start `persica` with the passkey example configuration:

```sh
cargo run -p persica-server --locked -- serve --config config/passkey.example.toml
```

## Enrolling a WebAuthn Passkey

The `/oauth2/webauthn/enroll` route registers resident WebAuthn credentials (`ES256` on P-256 and `Ed25519`) for the currently authenticated principal. `carozo` decodes CBOR and `COSE_Key` payloads with bounded linear parsers, while every HTML page loads the built-in `/assets/persica.css` stylesheet (`style-src 'self'`) and emits `Referrer-Policy: no-referrer` with zero inline `<script>` tags. When `[webauthn]` is configured, WebAuthn-enabled sign-in and passkey ceremony pages load the static `/assets/webauthn.js` script under the static `script-src 'self'; connect-src 'self'` policy without per-response CSP nonces. See [HTTP Endpoints Reference](../reference/http-endpoints.md#compiled-html-pages-branding-and-security-headers) for the canonical Content Security Policy (CSP) headers and route contracts.

Complete the following steps to enroll a passkey:

1. Authenticate as the target principal through `/oauth2/authorize` so that the browser holds a live `__Host-persica-session` cookie for `https://localhost:8080`.
2. Open `https://localhost:8080/oauth2/webauthn/enroll` in a WebAuthn-capable browser.
3. Start the enrollment ceremony from the page. The browser requests a single-use challenge with CSRF double-submit protection and invokes `navigator.credentials.create()` with `residentKey = "required"` and `userVerification = "required"`.
4. Approve the authenticator prompt using a platform biometric authenticator or a hardware security key that supports `ES256` or `Ed25519`.
5. Confirm that the server verifies the CBOR attestation object, records the `COSE_Key` public key, credential identifier, and initial `sign_count`, and displays enrollment confirmation.

When an enrolled passkey completes user verification (`UV` bit set), sign-in produces `acr = "urn:carozo:acr:2"` and `amr = ["hwk", "user", "mfa"]`. A presence-only assertion (`UP` bit set without `UV`) produces `acr = "urn:carozo:acr:1"` and `amr = ["hwk"]`. For authenticators reporting a non-zero `sign_count`, `persica` enforces a monotonic compare-and-swap on every assertion to reject cloned or replayed counters.

## Enrolling an RFC 6238 TOTP Factor and Recovery Codes

The `/oauth2/totp/enroll` route enrolls an RFC 6238 TOTP authenticator for the currently authenticated principal. This page serves zero JavaScript alongside the built-in `/assets/persica.css` stylesheet under the static zero-JavaScript CSP (see [HTTP Endpoints Reference](../reference/http-endpoints.md#compiled-html-pages-branding-and-security-headers)), and requires both a live `__Host-persica-session` cookie and CSRF double-submit verification. The server supports 6-digit codes on 30-second steps using `SHA1` (default) or `SHA256`.

Complete the following steps to enroll a TOTP factor:

1. Authenticate as the target principal so that the browser holds a live `__Host-persica-session` cookie.
2. Open `https://localhost:8080/oauth2/totp/enroll`.
3. Provision your authenticator application using the displayed `otpauth://` URI or Base32 shared secret.
4. Enter a valid 6-digit code from the authenticator application and submit the confirmation form.
5. Copy all 8 single-use recovery codes displayed upon activation and store them in offline secret storage.

The server renders plaintext recovery codes once during enrollment and stores only domain-separated SHA-256 digests. Each accepted TOTP sign-in advances `last_used_step` atomically, preventing reuse of any code from the same or an earlier 30-second window.

## Authenticating and Inspecting ID Token Claims

Principals can sign in through three interactive paths depending on their enrolled factors:

- **WebAuthn passkey:** When `[webauthn]` is configured, `Page::SignIn` at `/oauth2/authorize` loads `/assets/webauthn.js` with Conditional UI (`autocomplete="username webauthn"`) and reveals a passkey sign-in control alongside the standalone `/oauth2/webauthn/authenticate?handle=<handle>` ceremony page. After passkey sign-in completes, the browser navigates to the canonical cookie-bound `GET /oauth2/authorize/consent` route so parked handles never appear in URLs. Browsers with JavaScript disabled ignore the progressive passkey control and use password or TOTP sign-in on the same form.
- **Password and RFC 6238 TOTP code:** On the sign-in form, enter `username`, `password`, and the current 6-digit code in the optional `totp` input. For TOTP-enrolled principals, `persica` verifies the TOTP code before running Argon2id and commits `last_used_step` only after password verification succeeds.
- **Password and single-use recovery code:** On the sign-in form, enter `username`, `password`, and one unused recovery code in the `totp` input. After the password matches, `persica` deletes that recovery-code digest permanently so that no caller can reuse that code.

When a client requests the `openid` scope, `POST /oauth2/token` emits closed-vocabulary `acr` and `amr` claims on the signed ID token matching the factor used to establish the session:

| Sign-in method | `acr` claim | `amr` claim |
| --- | --- | --- |
| Password only | `urn:carozo:acr:1` | `["pwd"]` |
| Password and RFC 6238 TOTP code | `urn:carozo:acr:2` | `["pwd", "otp", "mfa"]` |
| Password and single-use recovery code | `urn:carozo:acr:2` | `["pwd", "mfa"]` |
| User-verified resident WebAuthn passkey | `urn:carozo:acr:2` | `["hwk", "user", "mfa"]` |
| Presence-only WebAuthn passkey | `urn:carozo:acr:1` | `["hwk"]` |

Verify that `/.well-known/openid-configuration` advertises `acr_values_supported` alongside `acr` and `amr` in `claims_supported`:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  https://localhost:8080/.well-known/openid-configuration
```

Relying parties must verify the ID token signature against `/oauth2/jwks` and check `iss`, `aud`, `nonce`, `exp`, `acr`, and `amr` before granting access to sensitive operations. Consult [HTTP Endpoints Reference](../reference/http-endpoints.md) for complete authorization and token wire contracts.

## Managing Lockout and Rate-Limit Interactions

The sign-in limiter counts failed password, TOTP, recovery-code, and passkey assertions uniformly under the configured `[lockout]` policy. By default, 5 failures within 60 seconds engage a 300-second cooldown returning HTTP `429 Too Many Requests` with a `Retry-After` header. All rejected credential attempts return one uniform refusal page without revealing which factor failed.

To clear an active lockout for a principal without waiting for `lockout.lockout_seconds` to expire, call the isolated administrative listener:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <admin-token>' \
  -X DELETE \
  https://localhost:8443/admin/v1/lockouts/demo
```

This command clears the attempt window for `demo`, returns HTTP `204`, and records an `admin_lockout_cleared` audit event. See [Configure Lockout Policy and Per-Peer Rate Limits](configure-lockout-and-rate-limits.md) to tune `[lockout]` and `[rate_limit]` thresholds.

## Inspecting and Resetting Factors Through the Administrative API

When a principal loses both a hardware authenticator and all recovery codes, an operator recovers access through the isolated `[admin]` listener (`admin.listen`). Every administrative route requires a valid Bearer token matching `admin.token_verifier` and records an immutable audit event.

1. Inspect non-secret factor metadata for a principal (passkey credential identifiers, sign counts, TOTP enrollment status, and remaining recovery-code count):

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <admin-token>' \
  https://localhost:8443/admin/v1/principals/demo/factors
```

This endpoint never exposes TOTP shared secrets, recovery-code digests, or password verifiers.

2. Delete one lost or compromised WebAuthn passkey by its base64url credential identifier:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <admin-token>' \
  -X DELETE \
  https://localhost:8443/admin/v1/principals/demo/passkeys/<credential_id>
```

3. Reset a principal's TOTP factor and invalidate all remaining recovery codes:

```sh
curl -fsS --http2 --cacert fixtures/tls/dev-certificate.pem \
  -H 'authorization: Bearer <admin-token>' \
  -X DELETE \
  https://localhost:8443/admin/v1/principals/demo/totp
```

After a reset completes, verify out of band that the principal re-enrolls a replacement passkey or TOTP authenticator on their next sign-in.

## Rolling Back Multi-Factor Configuration and Migration 0005

Choose the narrowest rollback scope that restores service safely.

### Disabling WebAuthn Routes Without Dropping Database State

To disable passkey ceremonies without modifying stored factors:

1. Remove the `[webauthn]` table from your TOML configuration file, or restore the previous configuration file.
2. Restart `persica serve --config <path>`.
3. Verify that `GET /readyz` returns HTTP `200` and that password and TOTP sign-in flows remain operational.

To return an individual principal to password-only sign-in while keeping MFA active for other accounts, delete that principal's factors with `DELETE /admin/v1/principals/{id}/passkeys/{credential_id}` and `DELETE /admin/v1/principals/{id}/totp`.

### Optional Advanced Recovery: Rolling Back PostgreSQL Migration 0005

Most operators disable `[webauthn]` in configuration or restore a pre-upgrade backup and skip this section. Use this optional advanced recovery procedure only if you must reverse migration `0005` in place before downgrading to an earlier `persica` release without multi-factor authentication.

Rolling back migration `0005` permanently removes all enrolled passkeys, TOTP secrets, hashed recovery codes, pending WebAuthn challenges, and persisted `acr` and `amr` columns. Always restore from a pre-upgrade backup when available, following [Backing Up and Restoring PostgreSQL State](backup-and-restore.md). To reverse migration `0005` in place, complete these steps:

1. Stop `persica` cleanly with `SIGINT` or `SIGTERM` so that no active transactions touch MFA tables.
2. Create a mode-`0600` logical backup before running any DDL statement:

```sh
pg_dump --no-owner --no-privileges --file persica-pre-rollback-0005.sql "$PERSICA_DATABASE_URL"
chmod 600 persica-pre-rollback-0005.sql
```

3. Inspect the applied migration `0005` schema objects in `psql` (`\dt`, `\d session`, `\d parked_request`, and `\d "grant"`), then execute the reversal inside one explicit transaction:

```sql
BEGIN;

DROP TABLE IF EXISTS auth_challenge;
DROP TABLE IF EXISTS principal_recovery_code;
DROP TABLE IF EXISTS principal_totp;
DROP TABLE IF EXISTS principal_passkey;

ALTER TABLE "grant"
    DROP COLUMN IF EXISTS amr,
    DROP COLUMN IF EXISTS acr;

ALTER TABLE session
    DROP COLUMN IF EXISTS amr,
    DROP COLUMN IF EXISTS acr;

ALTER TABLE parked_request
    DROP COLUMN IF EXISTS amr,
    DROP COLUMN IF EXISTS acr;

DELETE FROM _sqlx_migrations WHERE version = 5;
UPDATE instance SET schema_version = 4 WHERE id = 1;

COMMIT;
```

4. Restore your prior configuration file (removing `[webauthn]`) and start the earlier `persica` binary.
5. Probe `/readyz` over TLS 1.3 and confirm that the server returns HTTP `200` with `{"status":"ready","checks":{"signing":"ok","store":"ok"}}`.
