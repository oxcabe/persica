# Request an Access Token for a Service

Use the client credentials grant when a service calls an API on its own behalf. No user signs in. For access on behalf of a user, [connect a web app](connect-a-web-app.md) or [push an authorization request](push-authorization-requests.md).

The service in this guide uses two keys. Its registered signing key identifies the client through `private_key_jwt`. A separate Demonstrating Proof of Possession (DPoP) key binds the access token to the caller. Keep both private keys on the service host.

## Run the Working Example

From the repository root in the [development shell](../../CONTRIBUTING.md#development-environment), run the service test.

```sh
cargo nextest run --locked -p persica-server --test e2e_services_dpop \
  --no-capture services_dpop_example_config_and_memory_mode
```

The [test](../../crates/persica-server/tests/e2e_services_dpop.rs) starts temporary servers on free ports. Look for a `400 use_dpop_nonce` challenge, a verified `client_credentials` token, and an accepted `GET /reports` request. The last check runs [the resource server example](verify-dpop-requests.md) in memory.

The values below use [the standalone example configuration](../../config/services-dpop.example.toml). Its keys and credentials are public test data. If your library can already use the `sample-service` registration, skip to [signing the request](#sign-the-request).

## Register Your Own Service

In a new private directory on the service host, use `persica` and `jq` to generate a signing key and export the public JSON Web Key Set (JWKS).

```sh
persica keygen --kind signing --alg es256 --kid service-1 \
  --out service-1.pem > service-1.json
jq '{keys: [.jwk]}' service-1.json > service.jwks.json
```

Keep `service-1.pem` private. Copy only `service.jwks.json` to the Persica host. Check that the file has one `keys` array with `kid` set to `service-1`. Generate a separate DPoP key with your client's DPoP library. The proof carries its public key.

For a new server, put the following entry in the configuration. Replace the path with the location of the public JWKS. If you use the example file, replace the existing `sample-service` entry.

```toml
[[clients]]
identifier = "sample-service"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["example:read"]
audience = ["https://api.example.test"]
jwks_file = "/etc/persica/clients/service.jwks.json"
dpop_bound_access_tokens = true
```

This client has no callback and no shared secret. To register it on a running server, [reconcile the entry](../reference/configuration.md#declarative-reconciliation) or use [the administrative API](operate-admin-api-and-metrics.md). In a JSON request, send the public set as a `jwks` object in place of `jwks_file`.

For several replicas, generate a nonce key once with `persica keygen --kind dpop --out dpop-nonce.key`. Give each replica the same private file with mode `0600` and set `dpop.nonce_secret` to its path. Otherwise, a nonce from one replica can fail at the next.

## Sign the Request

Start Persica with the registration above or the unchanged local example. To use the example from the repository root, run the following command and leave it running.

```sh
cargo run -p persica-server --locked -- serve \
  --config config/services-dpop.example.toml
```

Wait for `listening`. Configure the client library to trust `fixtures/tls/dev-certificate.pem` for this test issuer only. Check the [discovery document](../reference/http-endpoints.md#discovery-metadata-endpoints) and keep these three values distinct.

- The client assertion names the issuer (`aud`) as `https://127.0.0.1:8080`.
- The proof targets the token endpoint (`htu`) at `https://127.0.0.1:8080/oauth2/token`.
- The access token names the API (`aud`) as `https://api.example.test`.

1. Sign a client assertion with the registered key. Set `typ` to `client-authentication+jwt`, `alg` to `ES256`, and `kid` to `service-1` or `sample-service-es256-1` for the fixture. Use `sample-service` for both `iss` and `sub`. Set `aud` to the [issuer alone](https://www.rfc-editor.org/rfc/rfc10070.html#section-4). Use a fresh `jti`, the current time as `iat`, and an `exp` 120 seconds later.
2. Sign a separate `dpop+jwt` proof with the DPoP key. Include its public `jwk`, the signing algorithm, `htm` set to `POST`, the token endpoint as `htu`, the current `iat`, and a fresh `jti`. Send it in the `DPoP` header.
3. POST the form to [the token endpoint](../reference/http-endpoints.md#token-exchange-workload-federation-and-refresh-endpoint) as `application/x-www-form-urlencoded`. Let your library encode these fields.

   - `grant_type` is `client_credentials`.
   - `scope` is `example:read`.
   - `client_assertion_type` is `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.
   - `client_assertion` is the compact signed JWT.

## Answer the Nonce Challenge

Read both the status and the headers. If you inspect a test request with `curl`, use `-sS -i` to keep both the headers and error body visible. For a first request without a nonce, the example server returns HTTP `400` with a `DPoP-Nonce` header and the following body.

```json
{"error":"use_dpop_nonce"}
```

Sign a **new assertion and a new proof**, each with a fresh `jti`. Put the header value in the proof's `nonce` claim. Use the same DPoP key. Retry the request and keep the latest `DPoP-Nonce` for this authorization server.

Expect HTTP `200`, `token_type` set to `DPoP`, and an access token. This grant issues no ID token or refresh token and disallows `openid`. The API [verifies the proof and the token together](verify-dpop-requests.md). It can issue a separate nonce challenge.

If the server returns `invalid_client`, check the registered `kid`, exact issuer, assertion lifetime, and single-use `jti`. Inspect [audit events](operate-admin-api-and-metrics.md#query-the-security-audit-trail) for `client_credentials_issued`, `dpop_nonce_required`, or `dpop_proof_rejected`. Stop the local server with `Ctrl+C`.

## Replace a Client Signing Key

Use the administrative listener to rotate the service's key independently of [Persica's issuer keys](rotate-signing-keys.md).

1. Generate a new service key with a distinct `kid`. Keep a copy of the current public set.
2. PUT a complete JWKS containing both public keys to `/admin/v1/clients/sample-service/jwks`. The body is the `{"keys":[...]}` object itself. Check for HTTP `200` and the `admin_client_jwks_updated` event.
3. Switch the service to the new signing key. Request a token and check that every instance uses the new `kid`. Wait for older assertions to expire.
4. PUT a set containing only the new public key. Update the copy used by reconciliation and recovery.

If the switch fails, restore the overlapping set through the same endpoint and use the previous client key while you investigate. Only restore a key you still trust.
