# OpenID Connect Conformance Profile and Traceability Matrix

This reference specifies the local OpenID Connect conformance profile enforced by the workspace release gate. It maps every applicable upstream OpenID Foundation test module identifier to its automated Rust check in `persica-testkit` and `persica-server`, and lists excluded profile options with their architectural rationale.

## Adopted Profile and Execution Cadence

- **Profile:** OpenID Connect **Basic OP** (`response_type=code`, static client registration, `private_key_jwt` with RFC 10070 issuer-only `aud`, `client_secret_basic`, public clients with mandatory PKCE `S256`, and `ES256`, `Ed25519`, `ES384`, and `ML-DSA` signing). The profile adds **RP-Initiated Logout 1.0**, **Pushed Authorization Requests (RFC 9126)**, **Demonstrating Proof of Possession (RFC 9449)**, **`client_credentials` (RFC 6749 section 4.4)**, and **RFC 9700 / RFC 9207** security controls.
- **Companion workload and agent verification suites:** Run `cargo nextest run -p persica-server --test e2e_workloads --locked` to verify RFC 8705 mutual TLS, RFC 8693 token exchange, RFC 8707 resource indicators, and RFC 7523 `jwt-bearer` federation. Run `cargo nextest run -p persica-server --test e2e_mcp_agents --locked` to verify Client ID Metadata Documents (CIMD), two-leg ID-JAG, RFC 9396 Rich Authorization Requests (RAR), and RFC 9470 step-up authentication.
- **Reproducible local commands:**

```sh
cargo nextest run -p persica-server --test e2e_protocols --locked
cargo xtask verify-all
```

- **Cadence:** Executes offline on every change inside `cargo xtask gate`, on every release candidate inside `cargo xtask verify-all` (and `nix run .#verify-all`), and on any change touching protocol handlers, JWT serialization or verification, discovery metadata, PAR, DPoP, client authentication, or logout behavior.

## Traceability Matrix for Applicable Modules

Every module below executes over real TLS 1.3 with ALPN `h2` against a live `persica` binary using `crates/persica-testkit/src/suites/conformance.rs`, companion protocol suites in `crates/persica-testkit/src/suites/`, and differential `openidconnect 4.1.0` verification driven by `crates/persica-server/tests/e2e_protocols.rs` and `crates/persica-server/tests/e2e_services_dpop.rs`:

| OpenID Foundation test module ID | Specification requirement | Local verification status |
| --- | --- | --- |
| `oidcc-discovery-endpoint-verification` | Discovery document serves every required RFC 8414, RFC 9126, RFC 9449, and OIDC Discovery 1.0 member matching `issuer` | Automated (`suites::conformance` and `suites::metadata`) |
| `oidcc-jwks-endpoint` | `/oauth2/jwks` serves valid RFC 7517 public signing keys without private members | Automated (`suites::conformance` and `suites::interop`) |
| `oidcc-ensure-registered-redirect-uri` | Exact redirect URI matching refuses unregistered targets with `400` and zero `Location` header | Automated (`suites::conformance`) |
| `oidcc-response-type-missing` | Missing `response_type` redirects `invalid_request`, `state`, and `iss` after client and redirect checks | Automated (`suites::conformance`) |
| `oidcc-unsupported-response-type` | Implicit `id_token` response type refused with `unsupported_response_type` and `iss` | Automated (`suites::conformance`) |
| `oidcc-pkce-mandatory-s256` | Missing or `plain` PKCE challenge refused per RFC 9700 and OAuth 2.1 baseline | Automated (`suites::conformance` and `suites::authorization_code`) |
| `oidcc-prompt-none-not-logged-in` | `prompt=none` without active session returns `login_required`, `state`, and `iss` | Automated (`suites::conformance`) |
| `oidcc-prompt-none-logged-in` | `prompt=none` with active session returns `consent_required` rather than bypassing explicit consent | Automated (`suites::conformance`) |
| `oidcc-prompt-login` | `prompt=login` forces fresh authentication even when a live session cookie is present | Automated (`suites::conformance`) |
| `oidcc-max-age-0` | `max_age=0` forces fresh authentication and emits `auth_time` in the ID token | Automated (`suites::conformance` and `suites::oidc`) |
| `oidcc-ensure-request-with-unknown-parameter-succeeds` | Unrecognized authorization query parameters are ignored per OIDC Core section 3.1.2.1 | Automated (`suites::conformance`) |
| `oidcc-server` | Authorization code flow issues ES256 ID token validated by independent `openidconnect 4.1.0` (`iss`, `sub`, `aud`, `exp`, `nonce`, `auth_time`, `at_hash`) | Automated (`suites::conformance` and `suites::oidc`) |
| `oidcc-userinfo-get` | `GET /oauth2/userinfo` with Bearer header returns matching `sub` and scope-filtered claims | Automated (`suites::conformance`) |
| `oidcc-userinfo-post-header` | `POST /oauth2/userinfo` with Bearer header returns identical claims | Automated (`suites::conformance`) |
| `oidcc-userinfo-post-body` | `POST /oauth2/userinfo` with `application/x-www-form-urlencoded` `access_token` returns identical claims | Automated (`suites::conformance`) |
| `oidcc-userinfo-bearer-header` | Invalid or revoked Bearer token returns `401` with `WWW-Authenticate: Bearer` | Automated (`suites::conformance`) |
| `oidcc-refresh-token` | Refresh rotation preserves `sub` and `auth_time` on refreshed ID tokens; replay revokes the grant immediately | Automated (`suites::conformance` and `suites::token_lifecycle`) |
| `oidcc-client-secret-basic` | Confidential client authenticates via HTTP Basic and rejects `client_secret` in form body | Automated (`suites::conformance`) |
| `oidcc-codereuse` | Reusing an authorization code returns `400 invalid_grant` and revokes previously issued tokens | Automated (`suites::conformance` and `suites::authorization_code`) |
| `oidcc-rp-initiated-logout-invalid-post-logout-redirect-uri` | Unregistered `post_logout_redirect_uri` fails closed with `400` and zero `Location` header | Automated (`suites::conformance`) |
| `oidcc-rp-initiated-logout` | Valid `id_token_hint` and registered `post_logout_redirect_uri` clear `__Host-persica-session` (`Max-Age=0`) and redirect with `state` | Automated (`suites::conformance` and `suites::oidc`) |
| `oidcc-rp-initiated-logout-session-invalidated` | Destroyed session cookie is no longer accepted on subsequent `prompt=none` requests | Automated (`suites::conformance`) |
| `fapi2-security-profile-id2-discovery-metadata` | Discovery metadata advertises PAR endpoint, `require_pushed_authorization_requests`, DPoP signing algorithms, `private_key_jwt`, `client_credentials`, and endpoint auth signing algorithms | Automated (`suites::conformance` and `suites::metadata`) |
| `oidcc-client-auth-private-key-jwt` | Confidential client authenticates with `private_key_jwt` (`ES256`, `aud == issuer`, `typ: "client-authentication+jwt"`) and obtains a `client_credentials` token | Automated (`suites::conformance` and `suites::services_dpop`) |
| `rfc10070-private-key-jwt-reject-endpoint-aud` | `private_key_jwt` assertions setting `aud` to `/oauth2/token` or `/oauth2/par` URLs fail closed with `invalid_client` per RFC 10070 | Automated (`suites::conformance` and `suites::services_dpop`) |
| `oidcc-client-auth-private-key-jwt-jti-replay` | Replaying a consumed `private_key_jwt` `jti` fails closed with `invalid_client` | Automated (`suites::conformance` and `suites::services_dpop`) |
| `par-push-and-authorize` | `POST /oauth2/par` returns `201 Created` with `urn:ietf:params:oauth:request_uri:...` and `expires_in`, and `GET /oauth2/authorize` completes exchange | Automated (`suites::conformance` and `suites::services_dpop`) |
| `par-request-uri-single-use-and-client-binding` | Reusing a consumed PAR `request_uri`, mismatching `client_id`, or adding extra query parameters fails closed with `400` and zero `Location` header | Automated (`suites::conformance` and `suites::services_dpop`) |
| `par-reject-nested-request-uri` | `POST /oauth2/par` carrying a nested `request_uri` parameter fails closed with `400 invalid_request` | Automated (`suites::conformance`) |
| `dpop-token-binding-and-nonce-rotation` | `POST /oauth2/token` challenges with `400 use_dpop_nonce` and `DPoP-Nonce`, issues `token_type: "DPoP"` and `cnf.jkt` on retry, and `/oauth2/introspect` reports `cnf.jkt` | Automated (`suites::conformance` and `suites::services_dpop`) |
| `dpop-par-header-and-jkt-binding` | `POST /oauth2/par` with a `DPoP` header binds the authorization code so token exchange with a different proof key fails closed with `400 invalid_dpop_proof` | Automated (`suites::conformance` and `suites::services_dpop`) |
| `dpop-proof-replay-and-claim-mismatch` | Replayed DPoP `jti`, mismatched `htm`, and mismatched `htu` fail closed with `400 invalid_dpop_proof` | Automated (`suites::conformance` and `suites::services_dpop`) |
| `dpop-userinfo-and-bearer-downgrade-refusal` | `/oauth2/userinfo` succeeds with `Authorization: DPoP`, RS `DPoP-Nonce`, and `ath`, and fails closed (`401`) on `Authorization: Bearer` downgrade or wrong DPoP key | Automated (`suites::conformance` and `suites::services_dpop`) |

## Excluded Profile Capabilities

The following upstream OpenID Foundation test plans and modules sit deliberately outside this profile:

| Excluded capability or OIDF module | Architectural rationale |
| --- | --- |
| `RS256` default ID token signing (`oidcc-idtoken-rs256`) | Deferred in the pure-Rust default build. First-party token signing uses `ES256`, `Ed25519`, `ES384`, and `ML-DSA`; external `RS256` and `PS256` support stays isolated strictly to verify-only federated assertions, and opt-in `legacy-rsa` signing remains deferred (see [Deliberate Scope Boundaries](../architecture/architecture.md#deliberate-scope-boundaries)). |
| Implicit and Hybrid OP profiles (`id_token`, `code id_token`, `code token`, `code id_token token`) | Prohibited by RFC 9700 and the OAuth 2.1 baseline; Persica serves `response_type=code` with mandatory PKCE `S256` only. |
| Dynamic Client Registration (`Dynamic OP`) | Omitted by design; operators provision clients statically through TOML, declaratively through `persica reconcile`, through the isolated `[admin]` API, or dynamically through opt-in Client ID Metadata Documents. |
| `client_secret_post` and `client_secret_jwt` | Confidential and workload clients authenticate with `private_key_jwt`, `tls_client_auth`, `self_signed_tls_client_auth`, secretless `federated_jwt`, or `client_secret_basic`; `client_secret_post` stays rejected. |
| JAR `request` objects (RFC 9101) and JWE encryption | JAR request objects and JWE remain deferred (see [Deliberate Scope Boundaries](../architecture/architecture.md#deliberate-scope-boundaries)). RFC 8705 mutual TLS runs on the dedicated `[mtls]` listener and passes automated verification in `e2e_workloads` (`suites::workloads`) under `cargo xtask gate`. |
| Front-channel and back-channel logout and Session Management iframe | RP-Initiated Logout 1.0 is implemented. Back-Channel Logout 1.0 remains deferred (see [Deliberate Scope Boundaries](../architecture/architecture.md#deliberate-scope-boundaries)), while third-party cookie iframes remain omitted per [Specifications Reference](specifications.md). |
