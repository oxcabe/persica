# Connect a Server-Side Web Application

Use this guide if your application has a backend that can keep a client secret and handle an HTTPS callback. Persica authenticates the user. Your application verifies the ID token and starts its own session.

For a sample that runs entirely in the browser, [try the local sign-in tutorial](../tutorials/first-sign-in.md). Never put a client secret in browser code.

## Check the Starting Conditions

Use an isolated test issuer with a test account. The browser and the application server must trust the issuer's certificate. Your OpenID Connect library must support HTTP/2, TLS 1.3, the issuer's [signing algorithm](../reference/conformance-profile.md), and PKCE with `S256` for confidential clients.

Choose two HTTPS routes that your application serves. This example uses the callback and sign-out routes from the `sample-confidential` client in [the local configuration](../../config/example.toml). Replace them with your application's exact URLs, including any port and trailing slash.

## Register the Client

On a fresh in-memory test server, run the following command from a private directory with the [`persica` binary](manage-keys-and-tls.md) available.

```sh
persica keygen --kind token \
  --out web-client.sha256
```

Save the `token` value from the single JSON response in your application's secret store. Keep the verifier file on the Persica host. Keep it readable only by the server account. The command creates it with mode `0600`.

Add the following entry to the server configuration before startup. Replace the verifier path with the absolute path to the file. Set `audience` to the identifier of your API. If you started from `config/example.toml`, replace its `sample-confidential` entry to avoid a duplicate ID.

```toml
[[clients]]
identifier = "sample-confidential"
client_type = "web"
redirect_uris = ["https://127.0.0.1:5174/callback"]
post_logout_redirect_uris = ["https://127.0.0.1:5174/signed-out"]
scopes = ["openid", "profile", "email"]
audience = ["https://api.example.test"]
secret_verifier = "/run/secrets/web-client.sha256"
issue_refresh_tokens = false
```

Start the server. With an existing PostgreSQL database, use [reconciliation](../reference/configuration.md#declarative-reconciliation) or the [administrative API](operate-admin-api-and-metrics.md) to update the stored client. Restarting with an edited bootstrap entry leaves an existing registration in place.

## Configure the Application

Set the issuer in your library to the exact `server.issuer` value. Require the `issuer` in [discovery](../reference/http-endpoints.md#discovery-metadata-endpoints) to match. Use the endpoints and `jwks_uri` from that document.

Use the same redirect URI as the registration, `https://127.0.0.1:5174/callback` for this example. Set these values in the library.

| Setting | Value for this client |
| --- | --- |
| Client ID | `sample-confidential` |
| Client secret | The `token` value from `keygen` |
| Token endpoint authentication | `client_secret_basic` |
| Response type and PKCE method | `code` and `S256` |
| Scopes | `openid profile email` |
| ID token signing algorithm | `ES256` for the local issuer |

The ID token names the client as its audience. The access token names the API. Use the ID token to establish who signed in.

## Check the Callback

1. Start a sign-in from your application. Have the library generate a fresh `state`, `nonce`, and PKCE verifier. Keep them with the initiating browser session. Send the challenge in the [authorization request](../reference/http-endpoints.md#authorization-request-processing).
2. Sign in at Persica and approve access. At the registered callback, check `state` and [the returned issuer](https://www.rfc-editor.org/rfc/rfc9207.html#section-2.4) before using the code. On refusal, display the error without starting a session.
3. Exchange the code once from the backend. Send the original redirect URI and verifier. Use HTTP Basic for the client credentials. Persica rejects a secret in the request body.
4. Have the library [validate the ID token](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation), including the signature, allowed algorithm, issuer, audience, expiry, and nonce. Check `at_hash` against the access token when present. Identify the user by the verified pair `(iss, sub)`.
5. If you request [UserInfo](../reference/http-endpoints.md#openid-connect-userinfo-endpoint), send the access token as a Bearer token. Require the same `sub` as in the ID token before using any claims. With the example account, expect `demo` and `demo@example.test`.

## Check Sign-Out

End the local application session. To end the Persica session too, navigate the browser to the [end-session endpoint](../reference/http-endpoints.md#rp-initiated-end-session-endpoint) with `client_id`, the registered `post_logout_redirect_uri`, and a fresh `state`. Confirm sign-out when prompted and verify `state` on return. A matching `id_token_hint` can skip confirmation.

On a cross-site redirect, use a top-level GET so that the browser sends the `SameSite=Lax` session cookie. [Token revocation](revoke-and-introspect-tokens.md) is a separate operation.

## Compare With a Working Client

From the repository root in the [development shell](../../CONTRIBUTING.md#development-environment), run the local protocol test.

```sh
cargo nextest run --locked -p persica-server --test e2e_protocols \
  conformance_basic_op_logout_pkjwt_par_dpop
```

The [test client](../../crates/persica-testkit/src/suites/conformance.rs) uses a separate issuer on a free port and public test credentials. It checks the callback, ID token, UserInfo subject, and sign-out redirect. It needs no running application or browser.

If registration fails, check the [client fields](../reference/configuration.md#client-registrations) and verifier permissions. To remove the test client, remove its entry and restart the in-memory server, or delete its stored registration through the administrative API. Delete the test secret and verifier when you finish.
