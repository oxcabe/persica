# Check, Refresh, and Revoke Tokens

Use [token introspection](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2) when an API needs the issuer's current decision. A verifier that checks only the signature and claims can continue to accept a revoked access token until it expires.

## Prepare a Test Client

Use a grant you can discard. Revocation affects the whole grant.

1. Choose a [confidential web client](connect-a-web-app.md) with HTTP Basic authentication. Set `issue_refresh_tokens = true` before sign-in. The `sample-confidential` registration in [the local configuration](../../config/example.toml) already allows refresh.
2. Pause automatic refresh in your test client. Sign in once. Save the successful token response as `initial.json` and the raw client secret as `client.secret`. Use fresh test credentials and a private directory outside the checkout. Use mode `0600` for both files.
3. In the same directory, save the issuer CA certificate as `ca-cert.pem`. With curl 8.3 or later, save these settings as `client.curl`. Substitute your client ID. The example uses a URL-safe secret and the local issuer at `https://127.0.0.1:8080`.

```text
silent
show-error
fail-with-body
http2
proto = "=https"
noproxy = "*"
cacert = "ca-cert.pem"
variable = "secret@client.secret"
expand-user = "sample-confidential:{{secret:trim}}"
```

**Use this file only with the trusted issuer.** It sends client credentials with each request. The examples use `jq -erj` to pass a single token to curl on standard input, without a trailing newline. This keeps tokens out of the terminal and command arguments.

## Introspect a Token

From the private directory, check the access token from sign-in.

```sh
jq -erj .access_token initial.json |
  curl -q --config client.curl --data-urlencode token@- \
    https://127.0.0.1:8080/oauth2/introspect
```

Expect `"active":true`. Check the client, audience, scopes, and expiry for the operation. Only the client that received the token or a confidential caller authorized for a matching `introspect_audiences` entry can see active metadata. If the result is `{"active":false}`, deny access. Check the [introspection response rules](../reference/http-endpoints.md#token-introspection-endpoint) before diagnosing the cause.

## Rotate a Refresh Token

Exchange the original refresh token **once**. Save the new response in a fresh private file.

```sh
umask 077
jq -erj .refresh_token initial.json |
  curl -q --config client.curl --data grant_type=refresh_token \
    --data-urlencode refresh_token@- https://127.0.0.1:8080/oauth2/token \
    --output replacement.json
```

If the request succeeds, [introspect the new access token](#introspect-a-token) with `replacement.json` in place of `initial.json`. Expect `"active":true` again.

In your application, serialize refreshes for a grant and replace the saved refresh token after success. **Reusing a rotated refresh token revokes the grant.** If the outcome is uncertain, start a fresh sign-in.

## Revoke the Grant

Submit the replacement refresh token. You can also revoke the grant with its access token.

```sh
jq -erj .refresh_token replacement.json |
  curl -q --config client.curl --include --data-urlencode token@- \
    https://127.0.0.1:8080/oauth2/revoke
```

[Revocation](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.2) returns HTTP `200` even for an unknown token. Check the **same replacement access token** again.

```sh
jq -erj .access_token replacement.json |
  curl -q --config client.curl --data-urlencode token@- \
    https://127.0.0.1:8080/oauth2/introspect
```

Expect `{"active":false}`. The issuer also refuses further refreshes for this grant. Inspect the [audit records](operate-admin-api-and-metrics.md) for `refresh_token_rotated`, `token_revoked`, and `grant_revoked`. Delete the local copies of test tokens and secrets. Sign in again to obtain a new grant.

## Change a Client Policy

To stop issuing refresh tokens on new sign-ins, remove the refresh grant from the client policy or set `issue_refresh_tokens = false`. Check the stored registration and test a new exchange. Revoke any existing grant that must end.

For PostgreSQL, apply policy and secret verifier changes through the [administrative API](operate-admin-api-and-metrics.md#register-clients-and-principals) or [reconciliation](../reference/configuration.md#declarative-reconciliation). A restart leaves existing registrations in place.

## Run the Protocol Test

To check the flow without a running application, use the [development shell](../../CONTRIBUTING.md#development-environment) at the repository root.

```sh
cargo nextest run --locked -p persica-server --test e2e_protocols \
  token_lifecycle_rotation_replay_revoke_introspect
```

Expect one passing test. The [test client](../../crates/persica-testkit/src/suites/token_lifecycle.rs) signs in against an isolated server, checks access and refresh tokens, rotates a refresh token, and verifies revocation. It also checks concurrent refreshes and replay.
