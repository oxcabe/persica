# OpenID Connect Compatibility

Persica supports a restricted OAuth and OpenID Connect profile. Check the client settings below before you register an application. **Clients that require `RS256` ID tokens cannot use Persica.**

## Client Requirements

**Connection.** Persica accepts HTTP/2 over TLS 1.3. Configure the client with the exact HTTPS issuer from the [discovery document](http-endpoints.md#discovery-metadata-endpoints). A host alias or a trailing slash changes the issuer.

**Browser sign-in.** Use the authorization code flow with `response_type=code`, the `openid` scope, and Proof Key for Code Exchange (PKCE) with `S256`. Persica accepts a query or a form at [the authorization endpoint](http-endpoints.md#authorization-request-processing). A client or deployment can require pushed authorization requests (PAR).

**ID tokens.** Check `id_token_signing_alg_values_supported` in discovery. The published key set determines which algorithms appear. Persica can sign with `ES256`, `ES384`, `Ed25519`, `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`. Check that the client can verify the active algorithm and any replacement before rotating keys.

**Client authentication.** Public clients identify themselves by client ID. Confidential clients can use HTTP Basic (`client_secret_basic`) or `private_key_jwt`. For a signed client assertion, set the audience to the issuer itself. Mutual TLS clients use the dedicated listener and the endpoint aliases in discovery.

## Excluded Profile Capabilities

The following limits affect application and provider selection.

- **RSA signing.** Persica can verify external RSA signatures but does not issue `RS256` ID tokens. This restriction prevents full Basic OpenID Provider support under [OpenID Connect Core section 15.1](https://openid.net/specs/openid-connect-core-1_0.html#ServerMTI).
- **Other flows.** Persica omits implicit, hybrid, password, and device grants. See the [standards reference](specifications.md) for individual extensions.
- **Shared secrets.** Persica rejects `client_secret_post` and `client_secret_jwt`. Requiring Basic for shared secrets differs from [OAuth 2.1 draft 17 section 2.4.1](https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-17.html#section-2.4.1).
- **Dynamic registration.** Persica has no OpenID Connect Dynamic Client Registration endpoint. Operators can use configuration, reconciliation, or the administrative API. [Client ID Metadata Documents](../how-to/authorize-mcp-agents.md) require explicit configuration.
- **Request objects and encryption.** Persica omits JWT-secured authorization request objects and JSON Web Encryption.
- **Logout.** Persica supports [RP-Initiated Logout](http-endpoints.md#rp-initiated-end-session-endpoint). It omits front-channel logout, back-channel logout, and the session management iframe.

## Local Verification

Persica has no [OpenID Foundation certification](https://openid.net/certification/connect_op_testing/). The identifiers below name local assertions. A passing test covers the behavior in the same row.

The [protocol tests](../../crates/persica-server/tests/e2e_protocols.rs) start a server and run the [conformance suite](../../crates/persica-testkit/src/suites/conformance.rs). An independent `openidconnect` client parses discovery and keys and verifies selected ID tokens. The [service tests](../../crates/persica-server/tests/e2e_services_dpop.rs) exercise PAR and Demonstrating Proof of Possession (DPoP).

```sh
cargo nextest run --locked \
  -p persica-server \
  --test e2e_protocols \
  --test e2e_services_dpop
```

The workspace gate also runs [workload tests](../../crates/persica-server/tests/e2e_workloads.rs) for federation, mutual TLS, and token exchange and [agent tests](../../crates/persica-server/tests/e2e_mcp_agents.rs) for delegated access and step-up authentication. The [verification guide](../how-to/verify-and-rollback.md#selecting-the-checks-to-repeat) covers additional checks that require PostgreSQL or external tools.

### Discovery and Authorization

These checks follow an application from discovery to a validated ID token. Requesting an ID token directly from the authorization endpoint produces `unsupported_response_type`.

| Local assertion | Expected result |
| --- | --- |
| `oidcc-discovery-endpoint-verification` | Both discovery documents match. The client recognizes the issuer and the `iss` response parameter. |
| `oidcc-jwks-endpoint` | The client parses a nonempty public key set. |
| `oidcc-ensure-registered-redirect-uri` | An unregistered redirect returns `400` without a redirect. |
| `oidcc-response-type-missing` | The redirect includes `invalid_request`, `state`, and `iss`. |
| `oidcc-unsupported-response-type` | Persica refuses the implicit flow. |
| `oidcc-pkce-mandatory-s256` | A missing PKCE challenge returns `invalid_request`. |
| `oidcc-ensure-request-with-unknown-parameter-succeeds` | An unknown parameter leaves the authorization redirect intact. |
| `oidcc-server` | The client verifies the ES256 ID token and nonce. The suite checks `sub`, `auth_time`, and `at_hash`. |

### Sessions and Logout

These checks distinguish an existing session from permission to issue a code.

| Local assertion | Expected result |
| --- | --- |
| `oidcc-prompt-none-not-logged-in` | Without a session, `prompt=none` returns `login_required`. |
| `oidcc-prompt-none-logged-in` | With a session, `prompt=none` returns `consent_required`. |
| `oidcc-prompt-login` | An existing session still leads to a fresh sign-in form. |
| `oidcc-max-age-0` | A zero maximum age requires fresh authentication. |
| `oidcc-rp-initiated-logout-invalid-post-logout-redirect-uri` | An unregistered destination returns `400` without a redirect. |
| `oidcc-rp-initiated-logout` | Logout clears the session cookie and returns `state` to the registered destination. |
| `oidcc-rp-initiated-logout-session-invalidated` | The old session no longer satisfies a silent sign-in. |

### Token Exchange and UserInfo

The suite checks the identity returned by UserInfo and the lifetime of the underlying grant.

| Local assertion | Expected result |
| --- | --- |
| `web-client-callback` | The web client checks the callback URI, `state`, and `iss` before exchanging the code. |
| `web-client-userinfo` | The web client verifies the ID token, matches the UserInfo subject, and reads the requested email address. |
| `web-client-logout` | Sign-out expires the session cookie and returns the logout state to the registered URL. |
| `oidcc-client-secret-basic` | Basic authentication succeeds. A secret in the form body returns `invalid_client`. |
| `oidcc-codereuse` | A second exchange fails and the earlier access token no longer works at UserInfo. |
| `oidcc-refresh-token` | Rotation preserves `sub` and `auth_time`. Reuse invalidates access under that grant. |
| `oidcc-userinfo-get` | The subject matches and the requested scopes determine the claims. |
| `oidcc-userinfo-post-header` | A POST with a Bearer header returns the same claims. |
| `oidcc-userinfo-post-body` | A POST with `access_token` in the form returns the same claims. |
| `oidcc-userinfo-bearer-header` | An invalid token returns `401` with a Bearer challenge. |

### Client Assertions and Pushed Requests

The suite exercises the audience of a client assertion and the binding between a pushed request and its client.

| Local assertion | Expected result |
| --- | --- |
| `fapi2-security-profile-id2-discovery-metadata` | Discovery advertises the PAR endpoint and the supported authentication, grant, and proof settings. |
| `oidcc-client-auth-private-key-jwt` | An ES256 client assertion authenticates a service requesting a token. |
| `rfc10070-private-key-jwt-reject-endpoint-aud` | An audience naming the token or PAR endpoint returns `invalid_client`. |
| `oidcc-client-auth-private-key-jwt-jti-replay` | Repeating the assertion ID returns `invalid_client`. |
| `par-push-and-authorize` | The PAR endpoint returns `201`. The client completes authorization with the request URI. |
| `par-form-start` | A form starts the request once. A later GET cannot reuse the handle. |
| `par-request-uri-single-use-and-client-binding` | Reuse, a different client, and extra query parameters each fail without a redirect. |
| `par-reject-nested-request-uri` | A nested `request_uri` returns `invalid_request`. |

### Proof-Bound Tokens

These checks cover DPoP at the token, PAR, and UserInfo endpoints.

| Local assertion | Expected result |
| --- | --- |
| `dpop-token-binding-and-nonce-rotation` | The retry after a nonce challenge returns a bound token. Introspection includes `cnf.jkt`. |
| `dpop-par-header-and-jkt-binding` | The token exchange requires the proof key used for the pushed request. |
| `dpop-proof-replay-and-claim-mismatch` | Repeated proof IDs and mismatched methods or targets return `invalid_dpop_proof`. |
| `dpop-userinfo-and-bearer-downgrade-refusal` | UserInfo accepts a valid bound request and refuses a different key or Bearer presentation. |
