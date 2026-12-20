# OpenID Connect Conformance Profile and Traceability Matrix

Persica supports a restricted OAuth and OpenID Connect authorization-code profile. The matrix maps protocol behaviors to local Rust tests. These tests do not establish [OpenID Foundation certification](https://openid.net/certification/connect_op_testing/).

## Adopted Profile and Execution Cadence

- **Authorization requests.** Clients start a code flow with a query or a form at [`/oauth2/authorize`](http-endpoints.md#authorization-request-processing). Both methods require PKCE `S256` and support pushed requests.
- **Client authentication and signing.** The profile includes `private_key_jwt` with an issuer-only `aud` and `client_secret_basic`. Persica signs ID tokens with `ES256`, `Ed25519`, `ES384`, or `ML-DSA`. See [Excluded Profile Capabilities](#excluded-profile-capabilities) for interoperability limits.
- **Companion workload and agent verification suites:** Run `cargo nextest run -p persica-server --test e2e_workloads --locked` to verify RFC 8705 mutual TLS, RFC 8693 token exchange, RFC 8707 resource indicators, and RFC 7523 `jwt-bearer` federation. Run `cargo nextest run -p persica-server --test e2e_mcp_agents --locked` to verify Client ID Metadata Documents (CIMD), two-leg ID-JAG, RFC 9396 Rich Authorization Requests (RAR), and RFC 9470 step-up authentication.
- **Reproducible local commands:**

```sh
cargo nextest run -p persica-server --test e2e_protocols --locked
cargo xtask verify-all
```

- **Cadence:** Executes offline on every change inside `cargo xtask gate`, on every release candidate inside `cargo xtask verify-all` (and `nix run .#verify-all`), and on any change touching protocol handlers, JWT serialization or verification, discovery metadata, PAR, DPoP, client authentication, or logout behavior.

## Traceability Matrix for Applicable Modules

The local suites exercise a running `persica` server over TLS 1.3 and HTTP/2. [Protocol tests](../../crates/persica-server/tests/e2e_protocols.rs) and [service tests](../../crates/persica-server/tests/e2e_services_dpop.rs) use the [shared suites](../../crates/persica-testkit/src/suites/). Selected checks use the independent `openidconnect` client.

| Scenario identifier | Behavior under test | Local verification status |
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
| `oidcc-max-age-0` | `max_age=0` presents a fresh sign-in form even with a live session | Automated (`suites::conformance` and `suites::oidc`) |
| `oidcc-ensure-request-with-unknown-parameter-succeeds` | Unrecognized authorization query parameters are ignored per OIDC Core section 3.1.2.1 | Automated (`suites::conformance`) |
| `oidcc-server` | GET and form POST flows issue ES256 ID tokens. The form flow verifies the token with the independent `openidconnect 4.1.0` client (`iss`, `sub`, `aud`, `exp`, `nonce`, `auth_time`, `at_hash`) | Automated (`suites::conformance` and `suites::oidc`) |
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
| `par-form-start` | A form POST consumes a pushed request. A subsequent GET with the same handle returns `400` without a redirect. | Automated (`suites::conformance`) |
| `par-request-uri-single-use-and-client-binding` | Reusing a consumed PAR `request_uri`, mismatching `client_id`, or adding extra query parameters fails closed with `400` and zero `Location` header | Automated (`suites::conformance` and `suites::services_dpop`) |
| `par-reject-nested-request-uri` | `POST /oauth2/par` carrying a nested `request_uri` parameter fails closed with `400 invalid_request` | Automated (`suites::conformance`) |
| `dpop-token-binding-and-nonce-rotation` | `POST /oauth2/token` challenges with `400 use_dpop_nonce` and `DPoP-Nonce`, issues `token_type: "DPoP"` and `cnf.jkt` on retry, and `/oauth2/introspect` reports `cnf.jkt` | Automated (`suites::conformance` and `suites::services_dpop`) |
| `dpop-par-header-and-jkt-binding` | `POST /oauth2/par` with a `DPoP` header binds the authorization code so token exchange with a different proof key fails closed with `400 invalid_dpop_proof` | Automated (`suites::conformance` and `suites::services_dpop`) |
| `dpop-proof-replay-and-claim-mismatch` | Replayed DPoP `jti`, mismatched `htm`, and mismatched `htu` fail closed with `400 invalid_dpop_proof` | Automated (`suites::conformance` and `suites::services_dpop`) |
| `dpop-userinfo-and-bearer-downgrade-refusal` | `/oauth2/userinfo` succeeds with `Authorization: DPoP`, RS `DPoP-Nonce`, and `ath`, and fails closed (`401`) on `Authorization: Bearer` downgrade or wrong DPoP key | Automated (`suites::conformance` and `suites::services_dpop`) |

## Excluded Profile Capabilities

Clients that depend on these capabilities require a different configuration or a different provider.

| Excluded capability or OIDF module | Architectural rationale |
| --- | --- |
| `RS256` ID token signing (`oidcc-idtoken-rs256`) | Persica verifies external RSA signatures but does not sign ID tokens with `RS256`. This restriction excludes full Basic OP support under [OpenID Connect Core section 15.1](https://openid.net/specs/openid-connect-core-1_0.html#ServerMTI). |
| Implicit and Hybrid OP profiles (`id_token`, `code id_token`, `code token`, `code id_token token`) | Persica supports only `response_type=code`. [RFC 9700 section 2.1.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.2) discusses the risks of returning access tokens in the authorization response. |
| Dynamic Client Registration (`Dynamic OP`) | Omitted by design; operators provision clients statically through TOML, declaratively through `persica reconcile`, through the isolated `[admin]` API, or dynamically through opt-in Client ID Metadata Documents. |
| `client_secret_post` and `client_secret_jwt` | Clients with a shared secret use `client_secret_basic`. Persica rejects secrets in the form body, which differs from [OAuth 2.1 draft 17 section 2.4.1](https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-17.html#section-2.4.1). |
| JAR `request` objects (RFC 9101) and JWE encryption | JAR request objects and JWE remain deferred (see [Deliberate Scope Boundaries](../architecture/architecture.md#deliberate-scope-boundaries)). RFC 8705 mutual TLS runs on the dedicated `[mtls]` listener and passes automated verification in `e2e_workloads` (`suites::workloads`) under `cargo xtask gate`. |
| Front-channel and back-channel logout and Session Management iframe | RP-Initiated Logout 1.0 is implemented. Back-Channel Logout 1.0 remains deferred (see [Deliberate Scope Boundaries](../architecture/architecture.md#deliberate-scope-boundaries)), while third-party cookie iframes remain omitted per [Specifications Reference](specifications.md). |
