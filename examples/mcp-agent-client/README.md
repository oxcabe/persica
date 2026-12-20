# Try MCP Tool Authorization

Watch a client read a tool result, receive a challenge for stronger authentication, and repeat the request with a second factor. A separate exchange shows how two issuers delegate read access. The tools return sample data. The delete call removes nothing.

For a **single-command check** without starting the examples yourself, [run the Rust integration test](../../docs/how-to/authorize-mcp-agents.md#run-the-local-checks). Use the steps below to see each server's output.

## Prepare a Local Trial

Use a fresh checkout with loopback ports `8080`, `8081`, `8443`, `8444`, `9090`, and `9443` free. Stop any previous Persica examples. Run `nix develop` from the repository root in each terminal. The shell supplies Python 3, OpenSSL, and curl with HTTP/2.

These examples share **public test keys and credentials**. Keep the listeners on loopback. The [client](agent.py) submits the test sign-in and consent forms itself. You need no browser, callback listener, or system trust changes.

Build the binaries once. If you set a custom Cargo target directory, substitute its path for `target` below.

```sh
cargo build --locked -p persica-server --bin persica -p xtask --bin xtask
```

## Start the Four Services

Use one terminal per process. Leave each running after its `listening` message. If a process exits, resolve the error before continuing.

**1. Start the [resource authorization server](resource-as.example.toml).** It issues access tokens for the tools. Expect the public address `127.0.0.1:8080` and administrative port `8443`.

```sh
target/debug/persica serve \
  --config examples/mcp-agent-client/resource-as.example.toml
```

**2. Start the [identity provider](idp.example.toml).** This second Persica process listens on `8081` and `8444`. You can omit it for the shorter run described below.

```sh
target/debug/persica serve \
  --config examples/mcp-agent-client/idp.example.toml
```

**3. Serve the client metadata.** Persica fetches the public registration from `https://127.0.0.1:9443/agent/client.json`. This URL is also the client ID for interactive authorization.

```sh
target/debug/xtask serve-cimd \
  --listen 127.0.0.1:9443 \
  --cert fixtures/tls/dev-certificate.pem \
  --key fixtures/tls/dev-key.pem
```

**4. Start the [sample tool server](../mcp-resource-server/README.md).** It listens on `9090` and trusts the issuer on `8080`.

```sh
python3 examples/mcp-resource-server/server.py
```

## Run the Client

From a final terminal, run the client once. To skip the second issuer and the last exchange, append `--skip-id-jag`.

```sh
python3 examples/mcp-agent-client/agent.py
```

Look for these results in order.

1. **Discovery.** The client finds the tool server's issuer and confirms support for URL client IDs and `mcp_tool` permissions.
2. **Read.** The client pushes a request, signs in as `demo`, checks the redirect, and obtains a proof-bound token. The read call succeeds with `urn:carozo:acr:1`.
3. **Delete.** The first call returns `401 insufficient_user_authentication`. This is expected. The client enrolls a time-based one-time password (TOTP) for `demo`, signs in again, and receives `urn:carozo:acr:2`. The next call succeeds.
4. **Delegation.** The identity provider issues an assertion for the authorization server on `8080`. That server exchanges the assertion for a read token. Confirm that the final read reports `demo` as the subject and `mcp-agent-idp` as the actor.

Both modes end with `mcp-agent-client: ok: all MCP agent authorization stages passed`. Check the two `[4/4]` messages to confirm that the optional exchange ran.

The [authorization guide](../../docs/how-to/authorize-mcp-agents.md#delegate-a-read-between-two-issuers) explains how the sample uses a local access token as the subject and where this differs from the ID-JAG draft.

## Stop or Repeat the Trial

Stop each service with `Ctrl+C`. The client removes its temporary signing key and cookie files on normal exit.

**Restart the resource authorization server before each run**, including after a failure that reached TOTP enrollment. Enrollment changes the in-memory `demo` account. A fresh client has no copy of that factor. Restarting the process on `8080` restores the original account.

If discovery fails, [check the resource metadata](../mcp-resource-server/README.md#inspect-the-resource-metadata) and the `listening` messages. If the exchange fails, compare the [events on each issuer](../../docs/how-to/authorize-mcp-agents.md#check-the-result-on-each-service).
