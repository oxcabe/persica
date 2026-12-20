# Sample MCP Agent Client

In this walkthrough, you run a local Model Context Protocol (MCP) agent client against two `persica` servers and the [Sample MCP Protected Resource Server](../mcp-resource-server/README.md). The sample demonstrates how an agent obtains narrow, key-bound tool permissions without static client secrets and escalates authentication when invoking high-risk tools.

The walkthrough completes four stages in sequence:

1. **Discovery:** Locates the authorization server from the protected resource server and checks advertised capabilities.
2. **Interactive authorization and consent:** Identifies the client by its metadata URL, pushes an authorization request with structured tool permissions, obtains a key-bound access token, and calls a read tool.
3. **High-risk tool step-up challenge:** Receives a stronger-authentication challenge on a delete tool, enrolls a local TOTP second factor, re-authenticates, and succeeds.
4. **Two-leg cross-domain token exchange:** Requests an enterprise identity assertion from the identity provider and exchanges it at the resource authorization server for a resource-bound access token.

## What the Sample Holds

The following table lists each file in this directory and its purpose:

| File | Contents |
| --- | --- |
| `agent.py` | End-to-end MCP agent client driving discovery, CIMD + PAR + PKCE + RAR + DPoP, RFC 9470 step-up, and two-leg ID-JAG |
| `resource-as.example.toml` | Local `persica` Resource Authorization Server configuration with `[cimd]`, `mcp_tool` RAR, DPoP nonces, and an `id_jag` trusted issuer |
| `idp.example.toml` | Local `persica` Enterprise Identity Provider configuration with `id_jag_targets` delegation policy |
| `README.md` | This walkthrough and execution guide |

## What the Sample Is Not

Review the following boundaries before reusing code from this directory:

- This sample is not a production MCP client SDK. It targets local protocol verification against development fixtures.
- This sample enrolls a fresh TOTP factor automatically on the in-memory `demo` account during the step-up walkthrough.
- This sample trusts the committed development certificate at `fixtures/tls/dev-certificate.pem` only on local loopback addresses.

## Step 1: Start the Resource Authorization Server and Enterprise IdP

Run these two commands from the repository root inside `nix develop` in separate terminals:

```sh
cargo run -p persica-server --bin persica --locked -- serve --config examples/mcp-agent-client/resource-as.example.toml
```

```sh
cargo run -p persica-server --bin persica --locked -- serve --config examples/mcp-agent-client/idp.example.toml
```

The Resource Authorization Server listens on `https://127.0.0.1:8080`, and the Enterprise Identity Provider listens on `https://127.0.0.1:8081`. Both servers enforce TLS 1.3 and HTTP/2 (`h2`).

## Step 2: Start the Local CIMD Metadata Host

Because `persica` resolves CIMD documents strictly over TLS 1.3 and HTTP/2, start the embedded CIMD metadata server with `cargo xtask` in a third terminal:

```sh
cargo xtask serve-cimd \
    --listen 127.0.0.1:9443 \
    --cert fixtures/tls/dev-certificate.pem \
    --key fixtures/tls/dev-key.pem
```

The metadata host serves `https://127.0.0.1:9443/agent/client.json` over TLS 1.3 HTTP/2 with `token_endpoint_auth_method: "none"` and `redirect_uris: ["http://127.0.0.1:5173/callback"]`.

## Step 3: Start the MCP Resource Server

Start the protected MCP resource server in a fourth terminal:

```sh
python3 examples/mcp-resource-server/server.py \
    --listen 127.0.0.1:9090 \
    --resource https://127.0.0.1:9090 \
    --issuer https://127.0.0.1:8080 \
    --ca-cert fixtures/tls/dev-certificate.pem \
    --tls-cert fixtures/tls/dev-certificate.pem \
    --tls-key fixtures/tls/dev-key.pem
```

The resource server listens on `https://127.0.0.1:9090` and publishes RFC 9728 metadata at `/.well-known/oauth-protected-resource`.

## Step 4: Run the MCP Agent Client

Run `agent.py` from the repository root in a fifth terminal:

```sh
python3 examples/mcp-agent-client/agent.py \
    --resource-url https://127.0.0.1:9090 \
    --cimd-client-id https://127.0.0.1:9443/agent/client.json \
    --idp-url https://127.0.0.1:8081 \
    --ca-cert fixtures/tls/dev-certificate.pem
```

Pass `--skip-id-jag` to run Stages 1 through 3 without starting the Enterprise Identity Provider.

## What the Client Verifies

The `agent.py` script executes four stages in sequence:

1. **Discovery:** Fetches `/.well-known/oauth-protected-resource` from the MCP resource server, resolves the advertised Authorization Server, fetches `/.well-known/oauth-authorization-server`, and confirms `client_id_metadata_document_supported: true` and `"mcp_tool"` in `authorization_details_types_supported`.
2. **Interactive MCP Authorization:** Generates an ephemeral ES256 DPoP keypair and PKCE `S256` verifier, pushes a PAR request with the CIMD `client_id` URL, `resource`, `authorization_details`, and `dpop_jkt`, completes sign-in and consent while verifying `state` and RFC 9207 `iss`, exchanges the code with `DPoP-Nonce` handling, and invokes `POST /mcp/tools/read`.
3. **RFC 9470 Step-Up Authentication:** Calls `POST /mcp/tools/delete` with the `urn:carozo:acr:1` token, parses `error="insufficient_user_authentication"`, `acr_values="urn:carozo:acr:2"`, and `max_age=60` from `WWW-Authenticate`, enrolls a TOTP factor for `demo`, repeats PAR and sign-in with TOTP, and verifies that `POST /mcp/tools/delete` succeeds with `acr: "urn:carozo:acr:2"`.
4. **Two-Leg ID-JAG Federation:** Obtains a subject token and an actor token from the Enterprise Identity Provider, exchanges them with `requested_token_type=urn:ietf:params:oauth:token-type:id-jag` to verify `token_type: "N_A"` and `typ: "oauth-id-jag+jwt"`, exchanges the ID-JAG via `jwt-bearer` at the Resource Authorization Server, and calls `POST /mcp/tools/read` with the resource-bound `at+jwt`.
