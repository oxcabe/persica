# Push an Authorization Request

Use a pushed authorization request (PAR) to send sign-in parameters directly from your backend to Persica. The browser then carries a short-lived reference. The user still signs in and approves access.

Start with a [working web client](connect-a-web-app.md) and a library that supports [PAR](https://www.rfc-editor.org/rfc/rfc9126.html). The example below uses `sample-par-client` in [the service configuration](../../config/services-dpop.example.toml). That client authenticates with `private_key_jwt`.

## Require PAR for One Client

Set `require_pushed_authorization_requests = true` in the client's registration. To require PAR for all clients, set the same field under `[policy]` after you verify that each one can push a request. Check the [discovery document](../reference/http-endpoints.md#discovery-metadata-endpoints) for `pushed_authorization_request_endpoint`. The discovery flag reports the server policy. A client can have a stricter registration.

For an existing PostgreSQL registration, apply the change with [reconciliation](../reference/configuration.md#declarative-reconciliation) or the [administrative API](operate-admin-api-and-metrics.md).

## Send the Parameters From the Backend

1. Save a fresh `state`, OpenID Connect `nonce`, and PKCE verifier with the browser session. Derive the `S256` challenge.
2. POST the authorization fields to [`/oauth2/par`](../reference/http-endpoints.md#pushed-authorization-request-endpoint) as `application/x-www-form-urlencoded`. Include `response_type=code`, the registered `redirect_uri`, `scope=openid profile`, `state`, `nonce`, `code_challenge`, and `code_challenge_method=S256`.
3. Authenticate the client in that request. For `sample-par-client`, include `client_assertion_type` and a [signed client assertion](configure-services-par-and-dpop.md#sign-the-request) with `iss` and `sub` set to `sample-par-client`. The sole audience remains `https://127.0.0.1:8080`, even when you send the assertion to `/oauth2/par`.
4. Expect HTTP `201`. Save the complete `request_uri` string and note `expires_in` in seconds. The server has validated the request. The user has yet to approve it.

## Send the Browser to Persica

Build the authorization URL with exactly two query parameters. Use `client_id=sample-par-client` and the `request_uri` value you just received. Let your library encode the value once. Leave `scope`, `state`, and the other original parameters out of this URL.

Open the URL in the browser. After consent, [check the callback](connect-a-web-app.md#check-the-callback) and exchange the code with the original verifier, redirect URI, and a fresh client assertion. If the handle expires or the browser tries to use it twice, start a new authorization request. Persica returns HTTP `400` without a redirect for an invalid handle.

## Bind the Code to a Proof Key

For a client that also requires DPoP, such as `sample-dpop-client`, sign a proof with `htm` set to `POST` and `htu` set to the PAR endpoint. Include the proof in the `DPoP` header. If you also send `dpop_jkt`, it must match the proof key.

Answer a [nonce challenge](configure-services-par-and-dpop.md#answer-the-nonce-challenge) with a fresh assertion and proof. This proof's `nonce` is separate from the OpenID Connect `nonce` in the form. Keep the latest authorization server nonce for the token request.

At code exchange, sign a new proof with the **same DPoP key**. Change `htu` to the token endpoint. For refresh requests, a public client retains the original proof key. A confidential client can switch proof keys on refresh.

## Verify or Undo the Change

In the [development shell](../../CONTRIBUTING.md#development-environment), run the local protocol test. Look for `par-push-and-authorize` and the DPoP binding checks.

```sh
cargo nextest run --locked -p persica-server --test e2e_protocols \
  --no-capture conformance_basic_op_logout_pkjwt_par_dpop
```

If a client cannot use PAR, restore its previous registration. If you changed the global policy, restore the previous policy and restart each affected server. Start a new sign-in and verify the callback.
