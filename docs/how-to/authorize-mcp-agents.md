# Authorize an MCP Tool Call

Give a Model Context Protocol (MCP) client permission to call a specific tool. The example grants a read and requires a stronger sign-in for a simulated delete. Persica issues the tokens. The tool server checks the action and decides whether to perform it.

Choose the path you need.

- To watch the complete flow with local credentials, [run the sample client](../../examples/mcp-agent-client/README.md).
- To connect a client by its metadata URL, [configure the resource issuer](#accept-a-client-metadata-url).
- To use an identity from another issuer, [delegate a read](#delegate-a-read-between-two-issuers). This path uses two registered clients and does not require URL client IDs.

## Run the Local Checks

In a [development shell](../../CONTRIBUTING.md#development-environment) at the repository root, run the integration test. It starts temporary services on loopback.

```sh
cargo nextest run --locked -p persica-server --test e2e_mcp_agents
```

Expect one passing in-memory test and one skipped PostgreSQL test. The [suite](../../crates/persica-testkit/src/suites/mcp_agents.rs) checks metadata, consent, proof binding, stronger authentication, and delegated access. Run `cargo xtask verify-postgres` to include the database case with a disposable PostgreSQL cluster.

## Accept a Client Metadata URL

Use an isolated deployment. Start with one HTTPS origin you control. The following example permits a client at `clients.example.test` to request two actions at `https://tools.example.test`. Substitute your own names throughout.

### Publish the Client Document

Serve this JSON at `https://clients.example.test/reader.json` over TLS 1.3 and HTTP/2. Keep the `client_id` identical to the document URL. Use a callback owned by the application.

```json
{
  "client_id": "https://clients.example.test/reader.json",
  "client_name": "Tool reader",
  "redirect_uris": ["https://reader.example.test/callback"],
  "grant_types": ["authorization_code"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none",
  "scope": "mcp:read mcp:delete"
}
```

This is a public client. Keep credentials out of the document. For `private_key_jwt`, publish the public keys inline in `jwks`. A remote `jwks_uri` or a shared secret causes the server to reject the document.

### Set Limits on the Issuer

Add the following table to the server configuration. Skip this step if you already use a [registered client](../reference/configuration.md#client-registrations). For that client, allow `mcp_tool` in `authorization_details_types` and configure the intended audience, scopes, pushed requests, and DPoP binding directly.

```toml
[cimd]
enabled = true
mode = "allowlist"
allowed_hosts = ["clients.example.test"]
allowed_audiences = ["https://tools.example.test"]
allowed_scopes = ["mcp:read", "mcp:delete"]
authorization_details_types = ["mcp_tool"]
require_par = true
dpop_bound_access_tokens = true
max_token_lifetime_seconds = 300
```

The policy limits all clients resolved through [Client ID Metadata Documents](../reference/configuration.md#client-metadata-documents). Restrict who can publish to an allowed host. The server intersects the requested metadata scopes with `allowed_scopes`. The loopback exceptions in the sample configuration are for the isolated example only.

Restart each replica. In [discovery](../reference/http-endpoints.md#discovery-metadata-endpoints), check for `client_id_metadata_document_supported` set to `true` and `mcp_tool` in `authorization_details_types_supported`. Discovery confirms the policy. A pushed request exercises the actual fetch.

## Request a Tool Permission

1. Read the [protected resource metadata](../../examples/mcp-resource-server/README.md#inspect-the-resource-metadata) from the intended tool server. Verify the resource URL and select a trusted authorization server. Check that the issuer in discovery matches exactly.
2. [Push an authorization request](push-authorization-requests.md) with the metadata URL as `client_id`, the registered callback, fresh state, and an S256 challenge. Send `resource=https://tools.example.test` and `scope=mcp:read`. Supply `dpop_jkt` for the key that the client will use at the token endpoint.
3. Include this JSON array as the value of the form field `authorization_details`. Encode it once with the rest of the form.

```json
[
  {
    "type": "mcp_tool",
    "locations": ["https://tools.example.test"],
    "actions": ["read"]
  }
]
```

Expect HTTP `201`. Use the resulting `request_uri` and `client_id` at the authorization endpoint. Confirm that consent names the expected client origin, resource, and action. Check the redirect, redeem the code with the verifier, and [handle the DPoP nonce](configure-services-par-and-dpop.md#answer-the-nonce-challenge).

At the tool server, [verify the access token and proof](verify-dpop-requests.md) for the actual request. Check the audience and the authorized action. A read grant cannot authorize a delete. The sample returns `403 insufficient_scope` when the action is absent.

## Answer a Step-Up Challenge

Request delete permission only when needed. Include the `delete` action and `mcp:delete` scope. The sample client asks for both actions up front so the first delete demonstrates a different refusal.

For a valid permission with insufficient authentication, the tool returns `401` with `error="insufficient_user_authentication"` in `WWW-Authenticate`. Read `acr_values` and `max_age` from that challenge.

1. Start a new authorization request with fresh state, PKCE values, and the same required permission. The example asks for `acr_values=urn:carozo:acr:2` and `max_age=60`.
2. Sign in with an [enrolled second factor or a passkey with user verification](configure-passkeys-and-totp.md). If the issuer returns `unmet_authentication_requirements`, stop the retry and resolve the missing factor.
3. Exchange the new code. Retry the tool with the new token and a fresh proof. Expect `200` and the required `acr`. The resource server must also check `auth_time` against its freshness policy.

## Delegate a Read Between Two Issuers

Use an Identity Assertion JWT Authorization Grant (ID-JAG) when an identity provider and the tool's authorization server have a trust agreement. Keep these addresses distinct in the [local example](../../examples/mcp-agent-client/README.md).

- The **identity provider** on `8081` issues an assertion for the authorization server on `8080`.
- The **authorization server** on `8080` exchanges the assertion for a token addressed to the tool on `9090`.
- The **tool** on `9090` accepts a token issued by `8080`. It never needs the identity provider's input token or the assertion.

### Configure the Trust Relationship

Adapt the two example registrations using [reconciliation](../reference/configuration.md#declarative-reconciliation) or the [administrative API](../reference/admin-api.md). Replace all public test material. Keep a copy of the previous registrations.

1. On the [identity provider](../../examples/mcp-agent-client/idp.example.toml), allow token exchange for the confidential client `mcp-agent-idp`. Add the receiving issuer, tool resource, `mcp:read`, and target client `mcp-agent-rs` under `delegation_policy.id_jag_targets`. The sample limits the assertion to 120 seconds.
2. On the [receiving server](../../examples/mcp-agent-client/resource-as.example.toml), register the provider's exact issuer and verification keys. Permit `id_jag`, restrict `subject_rules` to the intended identities, and allow `mcp:read`. The fixture accepts any subject in its test domain.
3. Register `mcp-agent-rs` as a confidential client for the [JWT bearer grant](../reference/http-endpoints.md#jwt-bearer-grant). Allow the tool audience, read scope, and `mcp_tool` details. Read both registrations back before proceeding.

### Exchange the Assertion

Authenticate as `mcp-agent-idp` to request [token exchange](../reference/http-endpoints.md#token-exchange-and-delegation). Supply the receiving issuer in `audience` and the tool URL in `resource`. Request the ID-JAG token type.

**Interoperability limit.** The example uses a local access token for the subject and a service token for the actor. Persica accepts the subject token in this flow. [Draft 06, section 4.3.3](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.html#section-4.3.3) excludes an access token issued for another purpose. Check the provider's supported identity assertions before connecting it.

The first response carries the assertion in `access_token` with `token_type` set to `N_A`. Authenticate as `mcp-agent-rs` at the receiving server. Submit that assertion once using the JWT bearer grant. Call the tool with the resulting access token. Expect the original subject and an `act` claim identifying the delegated actor.

## Check the Result on Each Service

Use [audit queries](../reference/admin-api.md#audit-records) on the issuer that processed the request.

- For a URL client ID, look for `client_metadata_resolved` or `client_metadata_rejected`. Check the document URL, redirect list, authentication method, and [fetch policy](../reference/configuration.md#outbound-fetches).
- For a permission refusal, check `authorization_details_refused`, the requested action, and the client audience. For `step_up_unmet`, compare the required strength with the available factors.
- For delegation, expect `id_jag_issued` at the provider and `id_jag_exchanged` at the receiving server. If only the first event appears, check the target client, audience, resource, and assertion expiry. Obtain a fresh assertion for another attempt.

## Withdraw Access

Remove a tool permission from the relevant registrations or dynamic policy. To disable URL clients, set `cimd.enabled = false` and restart each replica. Verify that discovery drops the capability and a fresh URL client request fails.

For delegation, remove the target from the source client and disable the corresponding issuer or grant on the receiving server. [Suspend the target client](../reference/admin-api.md#client-key-and-status-updates) if its existing grants must be revoked. Confirm the effective token state and account for [offline verification](../reference/http-endpoints.md#revocation-latency-contract).

To reverse a mistaken policy change, restore the previous complete registrations and configuration, restart where needed, and request fresh tokens.
