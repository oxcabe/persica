# Protocol and Cryptographic Specifications Reference

This reference catalogs the normative OAuth 2.0, OAuth 2.1, OpenID Connect, JOSE, cryptographic, transport, certificate management, multi-factor authentication, workload identity, agent authorization, and observability specifications governing Persica and `carozo`. Each table maps each standard to its canonical upstream publication URL, publication status, and Persica implementation status. For executable verification mappings, see [OpenID Connect Conformance Profile and Traceability Matrix](conformance-profile.md) and [HTTP Endpoints and Runtime Bounds Reference](http-endpoints.md).

## OAuth 2.0 and 2.1 Extensions

The `carozo` protocol core supports a subset of the OAuth 2.1 draft and selected OAuth 2.0 extensions. Persica omits the implicit and resource owner password credentials grants.

| Specification | Title and canonical link | Status | Persica implementation status |
| --- | --- | --- | --- |
| RFC 6749 | [The OAuth 2.0 Authorization Framework](https://www.rfc-editor.org/rfc/rfc6749) | Proposed Standard | Authorization code, refresh token, and `client_credentials` grants. Scope tokens use case-sensitive comparison under section 3.3. |
| RFC 6750 | [The OAuth 2.0 Authorization Framework: Bearer Token Usage](https://www.rfc-editor.org/rfc/rfc6750) | Proposed Standard | Implemented via `Authorization: Bearer` header and form body on `/oauth2/userinfo`; query-parameter tokens rejected |
| RFC 7009 | [OAuth 2.0 Token Revocation](https://www.rfc-editor.org/rfc/rfc7009) | Proposed Standard | Implemented at `POST /oauth2/revoke`, revoking the owning grant atomically across access and refresh tokens |
| RFC 7521 | [Assertion Framework for OAuth 2.0 Client Authentication and Authorization Grants](https://www.rfc-editor.org/rfc/rfc7521) | Proposed Standard | Implemented as the base assertion framework for `private_key_jwt` and `jwt-bearer` flows |
| RFC 7523 | [JSON Web Token (JWT) Profile for OAuth 2.0 Client Authentication and Authorization Grants](https://www.rfc-editor.org/rfc/rfc7523) | Proposed Standard | Implemented for `private_key_jwt` client authentication and `jwt-bearer` grants under RFC 10070 hardening |
| RFC 7636 | [Proof Key for Code Exchange by OAuth Public Clients](https://www.rfc-editor.org/rfc/rfc7636) | Proposed Standard (Erratum 5687) | Implemented as mandatory `S256` PKCE for all clients; `plain` method rejected |
| RFC 7662 | [OAuth 2.0 Token Introspection](https://www.rfc-editor.org/rfc/rfc7662) | Proposed Standard | Implemented at `POST /oauth2/introspect` for authenticated confidential clients |
| RFC 8252 | [OAuth 2.0 for Native Apps](https://www.rfc-editor.org/rfc/rfc8252) | Best Current Practice (BCP 212) | Implemented with loopback ephemeral port matching for `native` clients |
| RFC 8414 | [OAuth 2.0 Authorization Server Metadata](https://www.rfc-editor.org/rfc/rfc8414) | Proposed Standard | Implemented at `GET /.well-known/oauth-authorization-server` |
| RFC 8628 | [OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628) | Proposed Standard | Deferred (see [System Architecture](../architecture/architecture.md#deliberate-scope-boundaries)) |
| RFC 8693 | [OAuth 2.0 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693) | Proposed Standard | Implemented for delegation-only exchange with nested `act` chains and Leg 1 ID-JAG issuance |
| RFC 8705 | [OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens](https://www.rfc-editor.org/rfc/rfc8705) | Proposed Standard | Implemented on dedicated `[mtls]` listener (`tls_client_auth`, `self_signed_tls_client_auth`, `cnf.x5t#S256`, and `mtls_endpoint_aliases`) |
| RFC 8707 | [Resource Indicators for OAuth 2.0](https://www.rfc-editor.org/rfc/rfc8707) | Proposed Standard | Implemented for single and repeated `resource` audience narrowing across PAR, authorize, and token routes |
| RFC 9068 | [JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens](https://www.rfc-editor.org/rfc/rfc9068) | Proposed Standard | Uses `typ: "at+jwt"` and JWT access token claims. The issuer lacks the `RS256` signing support that section 2.1 requires. |
| RFC 9101 | [The OAuth 2.0 Authorization Framework: JWT-Secured Authorization Request (JAR)](https://www.rfc-editor.org/rfc/rfc9101) | Proposed Standard | Deferred (`request` parameter rejected; see [System Architecture](../architecture/architecture.md#deliberate-scope-boundaries)) |
| RFC 9126 | [OAuth 2.0 Pushed Authorization Requests](https://www.rfc-editor.org/rfc/rfc9126) | Proposed Standard | Implemented at `POST /oauth2/par` with single-use `request_uri` handles and optional global or per-client enforcement |
| RFC 9207 | [OAuth 2.0 Authorization Server Issuer Identification](https://www.rfc-editor.org/rfc/rfc9207) | Proposed Standard | Implemented on all authorization redirect responses with `authorization_response_iss_parameter_supported: true` |
| RFC 9396 | [OAuth 2.0 Rich Authorization Requests](https://www.rfc-editor.org/rfc/rfc9396) | Proposed Standard | Implemented with bounded `authorization_details`, allowlisted `type` values, HTML-escaped consent summaries, and downscoping |
| RFC 9449 | [OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449) | Proposed Standard | Implemented with `dpop+jwt` verification, stateless HMAC-SHA256 `DPoP-Nonce` rotation, `cnf.jkt`, `ath`, and PAR `dpop_jkt` |
| RFC 9470 | [OAuth 2.0 Step Up Authentication Challenge Protocol](https://www.rfc-editor.org/rfc/rfc9470) | Proposed Standard | Implemented with `acr_values`, `max_age`, atomic `required_acr` enforcement, and `unmet_authentication_requirements` errors |
| RFC 9700 | [Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700) | Best Current Practice (BCP 240) | Implemented baseline enforcing mandatory PKCE `S256`, exact redirect matching, rotating refresh tokens, and grant restrictions |
| RFC 9728 | [OAuth 2.0 Protected Resource Metadata](https://www.rfc-editor.org/rfc/rfc9728) | Proposed Standard | Reference specification for protected resources and MCP servers interoperating with Persica |
| RFC 10070 | [Updating the OAuth 2.0 JWT Client Authentication and Authorization Grant Profiles](https://www.rfc-editor.org/rfc/rfc10070) | Proposed Standard | Implemented with strict issuer-only `aud` and explicit `typ` separation across `private_key_jwt` and `jwt-bearer` |
| `draft-ietf-oauth-v2-1-17` | [The OAuth 2.1 Authorization Framework](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/17/) | Internet-Draft | Restricted [authorization-code profile](conformance-profile.md), `client_credentials`, and single-use refresh token rotation |
| `draft-ietf-oauth-client-id-metadata-document-03` | [OAuth Client ID Metadata Document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/03/) | Internet-Draft | Implemented as opt-in `[cimd]` resolver with SSRF-pinned fetches, host trust modes, and policy ceilings |
| `draft-ietf-oauth-identity-assertion-authz-grant-06` | [Identity Assertion Authorization Grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/06/) | Internet-Draft | Supports ID-JAG issuance and exchange with single-use `jti` values. Leg 1 also accepts local access tokens, which section 4.3.3 excludes as identity assertions. |

## OpenID Connect Specifications

Persica supports a [restricted OpenID Connect profile](conformance-profile.md), discovery metadata, and RP-Initiated Logout. Clients can start authorization with a query or a form body. Persica omits iframe-based logout and dynamic registration.

| Specification | Title and canonical link | Status | Persica implementation status |
| --- | --- | --- | --- |
| OIDC Core 1.0 (Errata Set 2) | [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) | Final Specification | Implemented for `response_type=code`, ID tokens (`at_hash`, `nonce`, `auth_time`, `acr`, `amr`), and `/oauth2/userinfo` |
| OIDC Core 1.0 Draft 36 | [OpenID Connect Core 1.0 (Errata Set 3 Draft 36)](https://openid.net/specs/openid-connect-core-1_0-36.html) | Implementer Draft | Aligned forward signal requiring issuer-only `aud` for `private_key_jwt` per RFC 10070 |
| OIDC Discovery 1.0 | [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) | Final Specification | Implemented at `GET /.well-known/openid-configuration` |
| RP-Initiated Logout 1.0 | [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html) | Final Specification | Implemented at `GET` and `POST /oauth2/session/end` with `id_token_hint` and `post_logout_redirect_uri` |
| Back-Channel Logout 1.0 | [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html) | Final Specification | Deferred (see [System Architecture](../architecture/architecture.md#deliberate-scope-boundaries)) |
| Front-Channel Logout 1.0 | [OpenID Connect Front-Channel Logout 1.0](https://openid.net/specs/openid-connect-frontchannel-1_0.html) | Final Specification | Omitted by design (third-party cookie iframe model not served) |
| Session Management 1.0 | [OpenID Connect Session Management 1.0](https://openid.net/specs/openid-connect-session-1_0.html) | Final Specification | Omitted by design (third-party cookie iframe polling not served) |
| Dynamic Client Registration 1.0 | [OpenID Connect Dynamic Client Registration 1.0](https://openid.net/specs/openid-connect-registration-1_0.html) | Final Specification | Omitted by design (clients provision via TOML, `persica reconcile`, `[admin]`, or opt-in CIMD) |
| OpenID Federation 1.0 | [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html) | Implementer Draft | Reference specification only |
| Identity Assurance 1.0 | [OpenID Connect for Identity Assurance 1.0](https://openid.net/specs/openid-connect-4-identity-assurance-1_0.html) | Implementer Draft | Reference specification only |

## JOSE and Cryptographic Standards

The `carozo` JOSE codec and `carozo-crypto` primitives implement classical elliptic-curve, Edwards-curve, post-quantum `ML-DSA`, verify-only external RSA, key derivation, and password hashing standards in pure Rust without C or assembly dependencies.

| Specification | Title and canonical link | Status | Persica implementation status |
| --- | --- | --- | --- |
| RFC 7515 | [JSON Web Signature (JWS)](https://www.rfc-editor.org/rfc/rfc7515) | Proposed Standard | Implemented for compact JWS signing and verification with strict algorithm pinning |
| RFC 7516 | [JSON Web Encryption (JWE)](https://www.rfc-editor.org/rfc/rfc7516) | Proposed Standard | Deferred (see [System Architecture](../architecture/architecture.md#deliberate-scope-boundaries)) |
| RFC 7517 | [JSON Web Key (JWK)](https://www.rfc-editor.org/rfc/rfc7517) | Proposed Standard | Implemented for public JWK sets (`EC`, `OKP`, `AKP`, and verify-only external `RSA`) |
| RFC 7518 | [JSON Web Algorithms (JWA)](https://www.rfc-editor.org/rfc/rfc7518) | Proposed Standard | Implemented for `ES256`, `ES384`, and verify-only external `RS256` and `PS256`; `none` and `HS*` rejected |
| RFC 7519 | [JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519) | Proposed Standard (Errata 8060, 5906, and 7720) | Implemented with witness-typed verification, strict claim bounds, and explicit time |
| RFC 7520 | [Examples of Protecting Content Using JSON Object Signing and Encryption](https://www.rfc-editor.org/rfc/rfc7520) | Informational | Reference test vectors used in unit and conformance suites |
| RFC 7638 | [JSON Web Key (JWK) Thumbprint](https://www.rfc-editor.org/rfc/rfc7638) | Proposed Standard | Implemented for SHA-256 JWK thumbprints (`cnf.jkt` and fixture key checks) |
| RFC 7797 | [JSON Web Signature (JWS) Unencoded Payload Option](https://www.rfc-editor.org/rfc/rfc7797) | Proposed Standard | Rejected (`b64: false` headers fail closed) |
| RFC 8725 | [JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725) | Best Current Practice (BCP 225) | Implemented (`typ` separation, algorithm allowlists, issuer and audience enforcement, zero embedded key trust) |
| RFC 9864 | [Fully-Specified Algorithms for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9864) | Proposed Standard | Implemented (`Ed25519` for first-party signing and verification; deprecates polymorphic `EdDSA`) |
| RFC 9964 | [Use of ML-DSA in JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9964) | Proposed Standard | Implemented for `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` with `kty: "AKP"` and `pub` |
| RFC 9881 | [Internet X.509 Public Key Infrastructure: Algorithm Identifiers for ML-DSA](https://www.rfc-editor.org/rfc/rfc9881) | Proposed Standard | Implemented for PKCS#8 `CHOICE` `seed` and `both` private key encodings |
| RFC 8017 | [PKCS #1: RSA Cryptography Specifications Version 2.2](https://www.rfc-editor.org/rfc/rfc8017) | Informational | Implemented strictly for verify-only external `RS256` and `PS256` (2,048-bit to 4,096-bit moduli) and WebPKI chains |
| RFC 8032 | [Edwards-Curve Digital Signature Algorithm (EdDSA)](https://www.rfc-editor.org/rfc/rfc8032) | Informational (Errata 6348, 5968, and 5930) | Implemented for strict `Ed25519` signing and verification |
| RFC 6979 | [Deterministic Usage of DSA and ECDSA](https://www.rfc-editor.org/rfc/rfc6979) | Informational (Erratum 3812) | Implemented for deterministic `ES256` and `ES384` signing with zero entropy dependency |
| RFC 2104 | [HMAC: Keyed-Hashing for Message Authentication](https://www.rfc-editor.org/rfc/rfc2104) | Informational | Implemented for TOTP and stateless `DPoP-Nonce` token authentication |
| RFC 5869 | [HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869) | Informational | Implemented for TLS 1.3 key schedules and PostgreSQL ACME private key encryption |
| RFC 6234 | [US Secure Hash Algorithms](https://www.rfc-editor.org/rfc/rfc6234) | Informational | Implemented for SHA-256, SHA-384, SHA-512, and TOTP-only SHA-1 |
| RFC 9106 | [Argon2 Memory-Hard Function for Password Hashing](https://www.rfc-editor.org/rfc/rfc9106) | Informational | Implemented for Argon2id credential verification within closed cost bounds and 4-permit blocking pool |
| RFC 5480 | [Elliptic Curve Cryptography Subject Public Key Information](https://www.rfc-editor.org/rfc/rfc5480) | Proposed Standard (Erratum 6670) | Implemented for P-256 and P-384 PKCS#8 and X.509 key encoding |
| RFC 8813 | [Clarifications for Elliptic Curve Cryptography Subject Public Key Information](https://www.rfc-editor.org/rfc/rfc8813) | Proposed Standard | Implemented for Subject Public Key Information parameter handling |
| SEC 2 v2.0 | [Recommended Elliptic Curve Domain Parameters](https://www.secg.org/sec2-v2.pdf) | Industry Standard | Implemented for `secp256r1` and `secp384r1` curve parameters |
| NIST FIPS 180-4, 202, 203, and 204 | [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | Federal Standards | Implemented for SHA-2, SHAKE256, ML-KEM-768 and ML-KEM-1024, and ML-DSA-44, ML-DSA-65, and ML-DSA-87 |

## Transport, ACME, MFA, Workload, Agentic, and Observability Standards

The `persica-tls` provider and `persica-server` runtime implement pure-Rust TLS 1.3 with hybrid post-quantum key exchange, automated certificate management, multi-factor authentication, workload identity, agentic authorization, and trace context propagation.

| Specification | Title and canonical link | Status | Persica implementation status |
| --- | --- | --- | --- |
| RFC 8446 | [The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446) | Proposed Standard | Implemented as the sole transport protocol across all listeners via `persica-tls` and `rustls` |
| RFC 9113 | [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113) | Proposed Standard | Implemented as required ALPN `h2` on every inbound listener; opt-in outbound HTTP/1.1 fallback isolated to `outbound_http` |
| RFC 10024 | [Hybrid Key Exchange in TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024) | Proposed Standard | Implemented (`X25519MLKEM768` and `SecP384r1MLKEM1024` preferred over classical groups) |
| RFC 8555 | [Automatic Certificate Management Environment (ACME)](https://www.rfc-editor.org/rfc/rfc8555) | Proposed Standard | Implemented as pure-Rust `tls.mode = "acme"` client for single-node and PostgreSQL HA deployments |
| RFC 8737 | [Automated Certificate Management Environment (ACME) TLS ALPN Challenge Extension](https://www.rfc-editor.org/rfc/rfc8737) | Proposed Standard | Implemented for `TLS-ALPN-01` challenge responses using `LazyConfigAcceptor` |
| RFC 9773 | [Automated Certificate Management Environment (ACME) Renewal Information (ARI) Extension](https://www.rfc-editor.org/rfc/rfc9773) | Proposed Standard | Implemented for proactive ARI renewal scheduling |
| RFC 6238 | [TOTP: Time-Based One-Time Password Algorithm](https://www.rfc-editor.org/rfc/rfc6238) | Informational | Implemented for `SHA1` (default) and `SHA256` with single-use step tracking and eight recovery codes |
| RFC 8176 | [Authentication Method Reference Values](https://www.rfc-editor.org/rfc/rfc8176) | Proposed Standard | Persica uses `pwd`, `otp`, `user`, and `mfa` from section 2 and `pop` from the [IANA registry](https://www.iana.org/assignments/authentication-method-reference-values/authentication-method-reference-values.xhtml). See the [authentication strength mapping](../architecture/domain-model.md#closed-authentication-strength-mapping). |
| RFC 8949 | [Concise Binary Object Representation (CBOR)](https://www.rfc-editor.org/rfc/rfc8949) | Internet Standard | Implemented as a bounded linear decoder for WebAuthn attestation objects in `carozo` |
| RFC 9052 and RFC 9053 | [CBOR Object Signing and Encryption (COSE) Structures](https://www.rfc-editor.org/rfc/rfc9052) and [Initial Algorithms](https://www.rfc-editor.org/rfc/rfc9053) | Internet Standard | Implemented for `COSE_Key` `ES256` (`-7`) and `EdDSA` (`-8`) WebAuthn passkey decoding |
| W3C WebAuthn Level 2 | [Web Authentication: An API for accessing Public Key Credentials Level 2](https://www.w3.org/TR/webauthn-2/) | W3C Recommendation | Implemented for discoverable resident passkey enrollment and sign-in with monotonic `sign_count` |
| W3C Trace Context | [Trace Context](https://www.w3.org/TR/trace-context/) | W3C Recommendation | Implemented for single-header `traceparent` parsing and bounded zero-SDK OTLP span export |
| SPIFFE X.509-SVID and JWT-SVID | [X.509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) and [JWT-SVID](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) | SPIFFE Standards | Implemented for per-trust-domain `spiffe_trust_bundles` mTLS verification and `jwt-bearer` workload federation |
| MCP Authorization | [Model Context Protocol Authorization](https://modelcontextprotocol.io/specification/draft/basic/authorization) | Specification | Implemented across OAuth 2.1, RFC 8707 `resource`, CIMD, ID-JAG, RAR, and RFC 9470 step-up |
