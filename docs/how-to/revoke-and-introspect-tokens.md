# Check, Refresh, and Revoke Tokens

Use [token introspection](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2) when an API needs the issuer's current decision. A valid signature alone cannot reveal a recent revocation. A verifier that checks only the signature and claims can continue to accept a revoked access token until it expires.

## Try the Complete Flow

To see the behavior without a running application, use the [development shell](../../CONTRIBUTING.md#development-environment) at the repository root.

```sh
cargo nextest run --locked -p persica-server --test e2e_protocols \
  token_lifecycle_rotation_replay_revoke_introspect
```

Expect one passing test. The [test client](../../crates/persica-testkit/src/suites/token_lifecycle.rs) signs in against an isolated server, checks access and refresh tokens, rotates a refresh token, and verifies revocation. It also checks concurrent refreshes and replay.

## Prepare a Test Client

Use the remaining steps only with a grant you can discard. Revocation affects the whole grant.

1. Use a [confidential web client](connect-a-web-app.md) with HTTP Basic authentication and refresh tokens enabled. For the web guide's registration, set `issue_refresh_tokens = true` **before** signing in. The `sample-confidential` client in [the local configuration](../../config/example.toml) already allows refresh.
2. Keep the client and server running against the same issuer. Set `trial` to an owner-only directory outside the checkout. Have the client save the original successful token response as `initial.json` and its raw client secret as `client.secret` there, both at mode `0600`. Use fresh test credentials. Pause automatic refresh in the client.
3. In the development shell, set the connection values to match your test issuer. The example uses the local configuration, a URL-safe secret, and curl 8.3 or later. Use `--noproxy '*'` only for this loopback test.

```sh
set -o pipefail
umask 077
issuer=https://127.0.0.1:8080
ca=fixtures/tls/dev-certificate.pem
client=sample-confidential
persica_client() {
  curl -fsS --noproxy '*' --http2 --cacert "$ca" \
    --variable "secret@$trial/client.secret" \
    --expand-user "$client:{{secret:trim}}" "$@"
}
```

## Introspect a Token

Read the access token without printing it or placing it in the command line.

```sh
persica_inspect() {
  jq -erj .access_token "$1" |
    persica_client --data-urlencode token@- "$issuer/oauth2/introspect" |
    jq 'if .active then {active, client_id, aud, scope, exp} else . end'
}
persica_inspect "$trial/initial.json"
```

Expect `"active":true`. Check the client, audience, scopes, and expiry for the operation. Only the client that received the token or a confidential caller authorized for a matching `introspect_audiences` entry can see active metadata. If the result is `{"active":false}`, deny access. Check the [introspection response rules](../reference/http-endpoints.md#token-introspection-endpoint) before diagnosing the cause.

## Rotate a Refresh Token

Exchange the original refresh token once. Save the new response separately and check its access token.

```sh
jq -erj .refresh_token "$trial/initial.json" |
  persica_client --data grant_type=refresh_token --data-urlencode refresh_token@- \
    "$issuer/oauth2/token" > "$trial/replacement.json"
persica_inspect "$trial/replacement.json"
```

Expect `"active":true` again. In an application, serialize refreshes for a grant and replace the saved refresh token after success. **Reusing a rotated refresh token revokes the grant.** If the outcome is uncertain, start a fresh sign-in instead of retrying the old token.

## Revoke the Grant

Submit the replacement refresh token. You can also revoke the grant with its access token.

```sh
jq -erj .refresh_token "$trial/replacement.json" |
  persica_client --data-urlencode token@- --write-out '%{http_code}\n' \
    "$issuer/oauth2/revoke"
persica_inspect "$trial/replacement.json"
```

[Revocation](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.2) returns HTTP `200` even for an unknown token. The check that matters here is the change from `"active":true` to `"active":false` for the replacement access token. The issuer also refuses further refreshes for this grant.

Inspect the [audit records](operate-admin-api-and-metrics.md) for `refresh_token_rotated`, `token_revoked`, and `grant_revoked`. Delete the local copies of test tokens and secrets after the exercise. Sign in again to obtain a new grant.

## Change a Client Policy

To stop issuing refresh tokens on new sign-ins, remove the refresh grant from the client policy or set `issue_refresh_tokens = false`. Check the stored registration and test a new exchange. Revoke any existing grant that must end.

For PostgreSQL, apply policy and secret verifier changes through the [administrative API](operate-admin-api-and-metrics.md#register-clients-and-principals) or [reconciliation](../reference/configuration.md#declarative-reconciliation). A restart leaves existing registrations in place.
