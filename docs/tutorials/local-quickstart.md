# Inspect a Local Issuer

Start Persica and find the information an OpenID Connect client needs before a user can sign in. You need two terminals and a checkout of this repository. Leave ports `8080` and `8443` free.

This exercise uses [the in-memory configuration](../../config/example.toml). The keys and credentials in the checkout are public. Keep the server on loopback and use only test data.

## Start the Server

Open both terminals at the repository root. In each terminal, enter the [development shell](../../CONTRIBUTING.md#development-environment).

```sh
nix develop
```

If you already have [the pinned Rust toolchain](../../rust-toolchain.toml) and a version of `curl` with HTTP/2 and TLS 1.3 support, you can use those instead.

In the first terminal, start Persica.

```sh
cargo run -p persica-server --locked -- serve --config config/example.toml
```

Wait for the `listening` log entry. Under `fields`, find `"issuer":"https://127.0.0.1:8080"`, `"alpn":"h2"`, and `"tls":"TLS1.3"`. Leave this terminal open.

## Check Readiness

In the second terminal, set the issuer and the path to the development certificate. The `--cacert` option trusts the certificate for that request alone.

```sh
issuer=https://127.0.0.1:8080
cert=fixtures/tls/dev-certificate.pem
curl -fsS --http2 --cacert "$cert" "$issuer/healthz"
curl -fsS --http2 --cacert "$cert" "$issuer/readyz"
```

The first request returns `{"status":"ok"}`. The process can answer requests. The second returns `{"status":"ready","checks":{"signing":"ok"}}`. Persica can also sign tokens.

## Find the Issuer and Signing Key

Use the same terminal to fetch the OpenID Connect discovery document.

```sh
curl -fsS --http2 --cacert "$cert" "$issuer/.well-known/openid-configuration"
```

Find three fields in the response.

- `issuer` matches `https://127.0.0.1:8080` exactly. Keep the IP address even if `localhost` resolves to the same machine.
- `authorization_endpoint` ends in `/oauth2/authorize`. This is where a client sends the browser to start sign-in.
- `jwks_uri` ends in `/oauth2/jwks`. This is where a client finds the public keys for checking signatures.

Fetch the public key set.

```sh
curl -fsS --http2 --cacert "$cert" "$issuer/oauth2/jwks"
```

Look for `"kid":"es256-fixture"` and `"alg":"ES256"`. The key ID matches the active signing key in the first terminal. The [HTTP reference](../reference/http-endpoints.md#discovery-metadata-endpoints) also shows how OAuth clients get the same metadata.

## Stop the Server

Press `Ctrl+C` in the first terminal. Wait for Persica to stop before starting [the sign-in tutorial](first-sign-in.md). It starts its own server on port `8080` and uses a different issuer.
