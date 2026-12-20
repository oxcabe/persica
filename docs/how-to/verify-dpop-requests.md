# Verify a DPoP Request at an API

A DPoP-bound token grants access only when the caller also proves possession of the bound private key. Check both the token and a fresh proof for this request before serving the resource.

The [Rust example](../../crates/persica-testkit/src/suites/services_dpop/resource.rs) authorizes `GET https://api.example.test/reports` for a registered service. It runs with a real token from [the service test](configure-services-par-and-dpop.md#run-the-working-example). It starts no HTTP listener for the API.

## Establish the Request Context

Configure the expected issuer, API audience, and allowed caller. Use the issuer's [public signing keys](../reference/http-endpoints.md#public-key-set-endpoint). Obtain the request method and external target URI from a trusted routing configuration. Exclude the query and fragment from the proof target.

Require a single `Authorization: DPoP <access-token>` header and a single `DPoP: <proof>` header. Reject duplicate credentials, tokens in the URL, and attempts to use a bound token as a Bearer token.

## Verify the Token and Proof

Follow `authorize_read` in the Rust example.

1. Call `VerifiedAccessToken::verify` with the compact token, expected issuer, trusted public keys, and current time. Check that the audience includes your API. Require the proof key thumbprint from `cnf.jkt`.
2. Build `DpopVerificationContext` with the issuer, the API's nonce key, nonce policy, lifetime, and current time. Keep this key separate from the authorization server's nonce key.
3. Call `VerifiedDpopProof::verify_for_resource` with the proof, HTTP method, target URI, original token, expected thumbprint, and context. This verifies the proof signature, key binding, method, URI, time, access token hash (`ath`), and nonce.
4. After verification, derive `ReplayJtiHash::for_dpop_proof` from the verified thumbprint and proof ID. Record the pair atomically. Refuse the request if the record already exists. If storage is unavailable, fail the request without serving data.
5. Check the caller and the permission the route requires. The example allows only the dedicated `sample-service` client acting as itself with `example:read`. A service token does not establish a user's identity.

Local signature checks cannot tell you whether a grant has since been revoked. If the API needs current grant status, [introspect the token](revoke-and-introspect-tokens.md#introspect-a-token) as an authorized confidential client. Continue to verify the request proof.

## Handle the API Nonce

If verification requests a nonce, send HTTP `401` with a resource server challenge. Replace the sample value with the nonce from `mint_dpop_nonce` using `DpopNonceSurface::ResourceServer`.

```http
WWW-Authenticate: DPoP error="use_dpop_nonce"
DPoP-Nonce: <resource-server-nonce>
Cache-Control: no-store
```

The caller signs a fresh proof with the same key, a new `jti`, the hash of the same access token, and the API's nonce. Return the next `DPoP-Nonce` on success. Keep the API nonce separate from the nonce used at [Persica's token endpoint](configure-services-par-and-dpop.md#answer-the-nonce-challenge). See [RFC 9449 section 9](https://www.rfc-editor.org/rfc/rfc9449.html#section-9) for the exchange.

For other refusals, use a `WWW-Authenticate: DPoP` challenge with the appropriate error.

| Condition | Status | Error |
| --- | --- | --- |
| Malformed request | `400` | `invalid_request` |
| Unacceptable token or audience | `401` | `invalid_token` |
| Invalid or repeated proof | `401` | `invalid_dpop_proof` |
| Required scope missing | `403` | `insufficient_scope` |

## Share Replay State Across Replicas

The test keeps a set for one request and its retry. A replicated API needs an atomic store shared by every replica and a common API nonce key.

Keep each replay record until the proof can no longer pass the time check. Carozo allows a proof up to 60 seconds ahead of the current time. Its maximum age is the greater of 60 seconds and the nonce lifetime. [Persica's verifier](../../crates/carozo/src/dpop.rs) starts retention at the later of receipt and proof issuance, then adds that maximum age and one second.

Run the [service test](configure-services-par-and-dpop.md#run-the-working-example). The `GET /reports` check confirms that the API accepts the retry and records the proof only once.
