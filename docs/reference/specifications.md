# Standards and Protocol Support

Use this page to match a protocol feature to its specification and check where Persica differs. The [HTTP reference](http-endpoints.md) describes requests and responses. [OpenID Connect compatibility](conformance-profile.md) lists client requirements and local checks.

- [Authorization requests](#authorization-requests), [tokens](#access-and-refresh-tokens), and [OpenID Connect](#openid-connect-specifications)
- [Assertion audiences](#assertion-audiences), [delegation](#delegation-and-workload-identity), and [authentication methods](#authentication-methods)
- [Signing and verification](#signing-and-verification), [transport](#transport-and-certificates), and [traces](#trace-propagation-and-export)

## Pinned Draft Revisions

Persica uses these revisions as the basis for specific features. A newer draft can describe different behavior.

- **[OAuth 2.1, draft 17](https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-17.html).** Persica supports authorization codes, rotating refresh tokens, and client credentials. For shared secrets, Persica requires HTTP Basic and rejects `client_secret_post`. [Section 2.4.1](https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-17.html#section-2.4.1) requires support for credentials in the request body.
- **[Client ID Metadata Document (CIMD), draft 03](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.html).** The optional [resolver](../../crates/persica-server/src/client_metadata.rs) fetches metadata from an HTTPS client ID. The [metadata policy](../../crates/carozo/src/cimd.rs) requires an exact `client_id` match and excludes static secrets, `jwks_uri`, and noninteractive grants.
- **[Identity Assertion JWT Authorization Grant (ID-JAG), draft 06](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.html).** [ID-JAG issuance](../../crates/carozo/src/token_exchange.rs) accepts a local ID token or an active local access token bound to the calling client. Accepting an access token differs from [section 4.3.3](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.html#section-4.3.3).
- **[OpenID Connect Core 1.0, draft 36 of errata set 3](https://openid.net/specs/openid-connect-core-1_0-36.html#ClientAuthentication).** Section 9 requires the issuer as a string for `private_key_jwt`. Persica also accepts a one-element array.

## OAuth 2.0 and 2.1 Extensions

[OAuth 2.0 (RFC 6749)](https://www.rfc-editor.org/rfc/rfc6749.html) defines the grant framework. Persica applies [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) to redirect matching, code protection, and refresh token rotation. It omits implicit, password, and [device grants (RFC 8628)](https://www.rfc-editor.org/rfc/rfc8628.html).

### Authorization Requests

The [authorization tests](../../crates/carozo/src/authorize/tests.rs) distinguish errors that permit a redirect from errors that must stay at the issuer.

- **PKCE** ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html) and [erratum 5687](https://errata.rfc-editor.org/eid5687/)). All clients using the authorization code flow must send a PKCE challenge with `S256`. The verifier belongs in the code exchange.
- **Native apps** ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html)). The [redirect matcher](../../crates/carozo/src/redirect.rs) allows a different port for a native loopback IP redirect. It rejects `localhost`.
- **Pushed requests** ([RFC 9126](https://www.rfc-editor.org/rfc/rfc9126.html)). A pushed authorization request (PAR) returns a single-use `request_uri` bound to the client. A client or the deployment can require PAR.
- **Request objects** ([RFC 9101](https://www.rfc-editor.org/rfc/rfc9101.html)). Persica rejects signed request objects (`request`). The PAR handle is a reference to parameters held by the server.
- **Issuer identification** ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html)). Authorization redirects include the issuer in `iss`.
- **Resource indicators** ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html)). One or more `resource` parameters narrow the audience at PAR, authorization, and token issuance.
- **Rich permissions** ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396.html)). [Rich authorization requests](../../crates/carozo/src/authorization_details.rs) use permitted `authorization_details` types. Refresh can narrow the approved permissions.
- **Step-up authentication** ([RFC 9470](https://www.rfc-editor.org/rfc/rfc9470.html)). After a resource challenges the client, the server evaluates `acr_values` and `max_age`. A sign-in below the required strength can return `unmet_authentication_requirements`.

### Access and Refresh Tokens

The [grant model](../architecture/domain-model.md) links a code, its access tokens, and the refresh token. Revocation and introspection consult the state of that grant.

- **Bearer tokens** ([RFC 6750](https://www.rfc-editor.org/rfc/rfc6750.html)). UserInfo accepts a bearer token in the authorization header or POST form. A query parameter cannot supply the token.
- **[Revocation](../../crates/carozo/src/revoke.rs)** ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html)). Revoking an access or refresh token revokes the owning grant.
- **[Introspection](../../crates/carozo/src/introspect.rs)** ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html)). Only an authenticated confidential client that owns the token or can inspect its audience can receive active metadata.
- **JWT access tokens** ([RFC 9068, section 2.1](https://www.rfc-editor.org/rfc/rfc9068.html#section-2.1)). Persica sets `typ` to `at+jwt` on access tokens. It lacks the required `RS256` signing support.
- **Proof of possession** ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html)). [DPoP tests](../../crates/persica-server/tests/dpop.rs) cover `dpop_jkt` at PAR, nonce rotation, `cnf.jkt` binding, and `ath` at UserInfo.
- **Certificate binding** ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html)). The dedicated mutual TLS listener accepts `tls_client_auth` and `self_signed_tls_client_auth`. Discovery lists endpoint aliases. Certificate-bound tokens carry `cnf.x5t#S256`.

## Assertion Audiences

[RFC 7521](https://www.rfc-editor.org/rfc/rfc7521.html) and [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html) separate client authentication from authorization grants. [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html#section-4) updates the audience rules. For `private_key_jwt`, the client sends the signed JWT in `client_assertion`. Both grants below use `assertion`.

| JWT purpose | Accepted `aud` |
| --- | --- |
| [Client authentication](../../crates/carozo/src/jwt/client_assertion.rs) | Only the Persica issuer, as a string or a one-element array. The token and PAR endpoint URLs fail. |
| [Workload JWT](../../crates/carozo/src/jwt/external.rs) | At least one value matches the Persica issuer, its token endpoint URL, or an entry in the trusted issuer's `accepted_audiences`. |
| [ID-JAG](../../crates/carozo/src/jwt_bearer.rs) | Only the receiving authorization server's issuer, as a string or a one-element array. Additional configured audiences do not apply. |

For client assertions, Persica accepts `client-authentication+jwt`, `JWT`, or an absent `typ`. It consumes each `jti` once. The ID-JAG verifier requires `oauth-id-jag+jwt` and a single-use `jti`. The generic workload verifier rejects `client-authentication+jwt` and `oauth-id-jag+jwt`.

## Delegation and Workload Identity

[Token exchange (RFC 8693)](https://www.rfc-editor.org/rfc/rfc8693.html) supports delegation only. Exchanged access tokens identify the actor in `act` and can retain an earlier actor chain. To request an ID-JAG, the client must name one `audience` and one `resource` that match a configured pair. The receiving server accepts that ID-JAG through the JWT bearer grant.

- **SPIFFE workloads.** Persica verifies [X.509-SVIDs](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) against trust domain bundles on the mutual TLS listener. [JWT-SVIDs](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) require a configured HTTPS issuer and trusted keys. See [SPIRE integration](../how-to/integrate-spire.md).
- **Model Context Protocol (MCP).** Persica acts as the authorization server. The protected resource publishes [RFC 9728 metadata](https://www.rfc-editor.org/rfc/rfc9728.html) under the [MCP authorization draft](https://modelcontextprotocol.io/specification/draft/basic/authorization). The [agent tests](../../crates/persica-server/tests/mcp_agents.rs) cover client metadata, ID-JAG, rich authorization requests, and step-up authentication.

## OpenID Connect Specifications

Persica implements the authorization code flow from [OpenID Connect Core 1.0, errata set 2](https://openid.net/specs/openid-connect-core-1_0.html). The [compatibility profile](conformance-profile.md) explains the `RS256` limitation and excluded flows.

| Standard | Persica behavior |
| --- | --- |
| [Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) and [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html) | Both [metadata documents](../../crates/carozo/src/discovery.rs) describe the same issuer. The published keys determine the ID token signing algorithms. |
| [Core, section 3.1](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth) | `response_type=code` with the `openid` scope can yield an ID token. The [local checks](conformance-profile.md#discovery-and-authorization) verify `nonce`, `auth_time`, `sub`, and `at_hash`. |
| [UserInfo](https://openid.net/specs/openid-connect-core-1_0.html#UserInfo) | The client compares `sub` with the ID token subject. Scope determines which additional claims the server returns. |
| [RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html) | The [logout handler](../../crates/carozo/src/logout.rs) checks the ID token hint against the session and validates any post-logout redirect. |

Persica has no [dynamic registration](https://openid.net/specs/openid-connect-registration-1_0.html), [front-channel logout](https://openid.net/specs/openid-connect-frontchannel-1_0.html), [back-channel logout](https://openid.net/specs/openid-connect-backchannel-1_0.html), or [session management iframe](https://openid.net/specs/openid-connect-session-1_0.html).

## Authentication Methods

The [domain model](../architecture/domain-model.md#closed-authentication-strength-mapping) maps factors to `acr` and `amr`. The strength levels are local to Persica. [RFC 8176](https://www.rfc-editor.org/rfc/rfc8176.html) defines `pwd`, `otp`, `user`, and `mfa`. The [IANA registry](https://www.iana.org/assignments/authentication-method-reference-values/authentication-method-reference-values.xhtml) also lists `pop` for proof of key possession.

| Method | Implementation |
| --- | --- |
| [Argon2id (RFC 9106)](https://www.rfc-editor.org/rfc/rfc9106.html) | The [password verifier](../../crates/carozo-crypto/src/password.rs) checks cost parameters before verification. |
| [TOTP (RFC 6238)](https://www.rfc-editor.org/rfc/rfc6238.html) | Persica supports SHA-1 and SHA-256 with [HMAC (RFC 2104)](https://www.rfc-editor.org/rfc/rfc2104.html) and prevents reuse of an accepted time step. |
| [WebAuthn Level 2](https://www.w3.org/TR/webauthn-2/) | [Discoverable passkeys](../../crates/carozo/src/webauthn.rs) require user presence. User verification raises the strength. The counter must advance unless both values are zero. |
| [CBOR (RFC 8949)](https://www.rfc-editor.org/rfc/rfc8949.html) and COSE ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html), [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053.html)) | The [passkey decoder](../../crates/carozo/src/cose.rs) accepts ES256 (`-7`) and EdDSA with Ed25519 (`-8`). |

## JOSE and Cryptographic Standards

The [token codec](../../crates/carozo/src/jwt/mod.rs) uses compact [JWS (RFC 7515)](https://www.rfc-editor.org/rfc/rfc7515.html) for [JWTs (RFC 7519)](https://www.rfc-editor.org/rfc/rfc7519.html). Persica excludes [JWE (RFC 7516)](https://www.rfc-editor.org/rfc/rfc7516.html) and [unencoded payloads (RFC 7797)](https://www.rfc-editor.org/rfc/rfc7797.html).

### Signing and Verification

[JWT best practices (RFC 8725)](https://www.rfc-editor.org/rfc/rfc8725.html) inform the distinct verifiers for access tokens, ID tokens, client assertions, and workload assertions. The [clock tests](../../crates/persica-server/tests/failure_modes.rs) show that a future `iat` alone does not invalidate a first-party access or ID token. This is a local interpretation of [reported erratum 7720](https://errata.rfc-editor.org/eid7720/).

| Standard | Persica behavior |
| --- | --- |
| [JWK (RFC 7517)](https://www.rfc-editor.org/rfc/rfc7517.html) and [thumbprints (RFC 7638)](https://www.rfc-editor.org/rfc/rfc7638.html) | Persica publishes [signing keys](../../crates/carozo/src/key.rs) as `EC`, `OKP`, or `AKP`. DPoP binds a token to the proof key's SHA-256 thumbprint. |
| [JWA (RFC 7518)](https://www.rfc-editor.org/rfc/rfc7518.html) and [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html) | Persica signs with deterministic ES256 and ES384. It rejects `none` and symmetric JWT signature algorithms. |
| [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) and [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) | New Ed25519 signatures use `Ed25519`. The JWS verifier also recognizes the older `EdDSA` name. |
| [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` use `AKP` keys with `alg` and `pub`. [Key import](../../crates/carozo-crypto/src/mldsa.rs) accepts the [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) PKCS#8 forms `seed` and `both`. |
| [PKCS #1 (RFC 8017)](https://www.rfc-editor.org/rfc/rfc8017.html) | [External key verification](../../crates/carozo/src/external_key.rs) supports `RS256` and `PS256`. The tests use [RFC 7520](https://www.rfc-editor.org/rfc/rfc7520.html) examples. Persica never issues RSA signatures. |

### Hashes and Key Derivation

The [digest module](../../crates/carozo-crypto/src/digest.rs) uses SHA-256, SHA-384, and SHA-512 ([RFC 6234](https://www.rfc-editor.org/rfc/rfc6234.html), [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)). It uses SHAKE256 ([FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)) for `at_hash` on ML-DSA ID tokens. SHA-1 is limited to TOTP.

[HKDF (RFC 5869)](https://www.rfc-editor.org/rfc/rfc5869.html) serves the TLS 1.3 key schedule and [ACME key storage](../../crates/persica-server/src/acme/storage.rs) in PostgreSQL.

## Transport and Certificates

All inbound HTTP traffic uses [HTTP/2 (RFC 9113)](https://www.rfc-editor.org/rfc/rfc9113.html) over [TLS 1.3 (RFC 8446)](https://www.rfc-editor.org/rfc/rfc8446.html). The [provider policy](dependencies.md#transport-security-provider-policy) describes the outbound HTTP/1.1 exception.

| Standard | Persica behavior |
| --- | --- |
| [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) and [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | The [TLS provider](../../crates/persica-tls/src/lib.rs) prefers `X25519MLKEM768` and `SecP384r1MLKEM1024` before classical groups. |
| [RFC 5480](https://www.rfc-editor.org/rfc/rfc5480.html) and [RFC 8813](https://www.rfc-editor.org/rfc/rfc8813.html) | The [provider's signing keys](../../crates/persica-tls/src/sign.rs) expose public key information for P-256 and P-384 certificate matching. |
| [ACME (RFC 8555)](https://www.rfc-editor.org/rfc/rfc8555.html) and [RFC 8737](https://www.rfc-editor.org/rfc/rfc8737.html) | The [ACME client](../../crates/persica-server/src/acme/mod.rs) answers TLS-ALPN-01 on the public listener. The `acme-tls/1` handshake ends before HTTP routing. |
| [Renewal information (RFC 9773)](https://www.rfc-editor.org/rfc/rfc9773.html) | Persica uses the suggested renewal window when available. [Local tests](../../crates/persica-server/tests/acme.rs) use an in-process ACME server. |

## Trace Propagation and Export

The [trace exporter](../../crates/persica-server/src/telemetry.rs) accepts version `00` of the [W3C Trace Context](https://www.w3.org/TR/trace-context/) `traceparent` header. It exports request spans over [OTLP](https://opentelemetry.io/docs/specs/otlp/) using gRPC or HTTP. The [wire tests](../../crates/persica-server/tests/telemetry.rs) check both transports.
