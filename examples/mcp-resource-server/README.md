# Inspect a Protected MCP Tool

The [sample server](server.py) exposes two HTTP actions. It checks access tokens and asks for stronger authentication before approving a simulated delete. Both actions return JSON. Neither action modifies data.

Use the [client walkthrough](../mcp-agent-client/README.md) to run the complete flow. The shorter check below needs only the tool server. It shows how a client discovers the issuer before it has a token.

## Inspect the Resource Metadata

In a [development shell](../../CONTRIBUTING.md#development-environment) at the repository root, start the server. Keep it on loopback. All example credentials and keys are public.

```sh
python3 examples/mcp-resource-server/server.py
```

Expect `mcp-resource-server listening on https://127.0.0.1:9090`. In another development shell, read the metadata and call a tool without a token.

```sh
tool=https://127.0.0.1:9090
ca=fixtures/tls/dev-certificate.pem
curl -fsS --noproxy '*' --cacert "$ca" \
  "$tool/.well-known/oauth-protected-resource" | jq .
curl -i -sS --noproxy '*' --cacert "$ca" \
  -X POST "$tool/mcp/tools/read"
```

The first response names `https://127.0.0.1:9090` as the resource and `https://127.0.0.1:8080` in `authorization_servers`. It lists `mcp_tool` as a supported authorization detail type. The second request returns `401`. The `WWW-Authenticate` header includes the resource metadata URL.

Use `Ctrl+C` to stop the server. If you continue with the client walkthrough while it runs, skip the second start of this server.

## Interpret Tool Responses

Both `POST /mcp/tools/read` and `POST /mcp/tools/delete` require a signed access token from the configured issuer. The audience must include this resource. The `authorization_details` array must grant the requested action under `type` set to `mcp_tool`. If a detail lists `locations`, it must include this resource.

- **`200`.** The action was authorized. The read response reports the subject, client, actor, and permissions. The delete response includes authentication strength, methods, and time.
- **`401`.** Check the challenge. An absent, invalid, or expired token, or an invalid proof, requires a valid credential. For `insufficient_user_authentication`, [repeat authorization](../../docs/how-to/authorize-mcp-agents.md#answer-a-step-up-challenge) with the requested strength and freshness. Delete requires `urn:carozo:acr:2` and a sign-in within 60 seconds by default. Change the interval with `--max-age`.
- **`403 insufficient_scope`.** The requested action is missing. A stronger sign-in alone cannot grant it.
- **`503`.** Check that the issuer and public keys are reachable. `GET /healthz` reports the local process only.

## Scope of the Example

The Python server uses HTTP/1.1 over TLS 1.3. It uses curl over HTTP/2 to fetch Persica's JWKS and OpenSSL to check ES256, ES384, or Ed25519 signatures. It checks the signed `at+jwt` type, issuer, audience, and times locally. A cached public key can remain in use for five minutes. The server does not [introspect tokens](../../docs/how-to/revoke-and-introspect-tokens.md).

For `cnf.jkt`, the server requires the DPoP authorization scheme and a fresh signed proof of the method, URL, and access token. Its bounded replay cache lives in one process. A restart loses this history. The sample rejects certificate-bound tokens.

These endpoints demonstrate authorization decisions for tools. They provide no general MCP transport or tool registry. For a Rust resource server, see [Verify a DPoP Request at an API](../../docs/how-to/verify-dpop-requests.md).
