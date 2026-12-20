# Persica Learning Tutorials

These tutorials walk first-time users through concrete, repeatable local exercises from start to finish. All four walkthroughs use committed development fixtures so you can inspect live protocol traffic without provisioning external infrastructure.

## Recommended Learning Progression

Follow these exercises in order to build familiarity from basic server startup through interactive browser sign-in and agent authorization:

1. [Local Server Quickstart](local-quickstart.md): Start `persica` with the sample in-memory configuration, check `/healthz` and `/readyz`, and fetch discovery metadata and the JSON Web Key Set over TLS 1.3 HTTP/2.
2. [Sample Browser Client](../../examples/browser-client/README.md): Run a zero-dependency browser application to complete an OpenID Connect PKCE `S256` login, enroll a WebAuthn passkey, and verify the signed ID token locally.
3. [Sample MCP Protected Resource Server](../../examples/mcp-resource-server/README.md): Start a local Model Context Protocol protected resource server that publishes RFC 9728 metadata, verifies `at+jwt` signatures and DPoP proofs, validates `authorization_details`, and issues step-up challenges.
4. [Sample MCP Agent Client](../../examples/mcp-agent-client/README.md): Drive an end-to-end agent client across discovery, Client ID Metadata Documents (CIMD), Pushed Authorization Requests (PAR), Rich Authorization Requests (RAR), DPoP, step-up authentication, and two-leg ID-JAG federation.

## Next Steps After Local Walkthroughs

When you are ready to move beyond development fixtures, browse the operational guides in [How-To Guides Index](../how-to/README.md) or return to the [Documentation Hub](../README.md).
