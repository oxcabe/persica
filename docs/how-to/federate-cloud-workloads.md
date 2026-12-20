# Exchange a Workload Identity for an API Token

Choose the credential that the workload can present. Each route requests access to `https://ledger.example.test` with the scope `ledger:read`.

| Input | Task |
| --- | --- |
| Kubernetes ServiceAccount token or CI identity token | [Exchange an external JWT](#exchange-an-external-jwt) |
| CA-issued certificate or pinned self-signed certificate | [Authenticate with mutual TLS](#authenticate-with-mutual-tls) |
| A caller token and a separate gateway signing key | [Delegate a request through a gateway](#delegate-a-request-through-a-gateway) |
| SPIRE X.509-SVID or JWT-SVID | [Integrate SPIRE workload identities](integrate-spire.md) |

## Prepare the Operator and Workload Environments

Use an isolated evaluation deployment. Replace the example names and paths with your own. For multiple replicas or replay protection across restarts, use [PostgreSQL](deploy-with-postgresql.md). An in-memory server loses runtime registrations, grants, and replay records on restart.

### On the Operator Host

Prepare the [administrative token, CA certificate, and curl settings](operate-admin-api-and-metrics.md#connect-to-the-administrative-listener) in a private directory. The examples use `https://admin.persica.example.test:8443` for the private listener.

Choose a registration below and save it as `workload.toml`, separate from `persica.toml`. Before replacing an existing entry, save its full desired state and referenced files. Apply the registration from this directory.

```sh
persica reconcile --file workload.toml \
  --admin-url https://admin.persica.example.test:8443 \
  --admin-token-file admin.token --ca-bundle ca-cert.pem
```

Expect the JSON summary to count one created or updated client and, for a new federation, one issuer. Check for [partial writes](../reference/configuration.md#declarative-reconciliation) if reconciliation fails.

### On the Workload Host

Use `jq` and curl 8.3 or later with HTTP/2 and TLS 1.3. Keep the administrative token off this host. Work in a new private directory for this exercise. Choose another name if the directory already exists.

```sh
umask 077
mkdir -m 700 ~/persica-workload && cd ~/persica-workload
```

Check the public issuer and its advertised endpoints. The examples use `/etc/persica/ca.pem` for the CA certificate that the workload trusts.

```sh
curl -q -fsS --http2 --cacert /etc/persica/ca.pem \
  https://persica.example.test/.well-known/oauth-authorization-server |
  jq '{issuer, token_endpoint, mtls_endpoint_aliases}'
```

Confirm the exact issuer and endpoints before sending a credential. The [curl variables](https://curl.se/docs/manpage.html#--variable) read credentials from files to keep them out of command arguments. Stop on any command failure. A previous token file can remain after a failed request.

## Exchange an External JWT

Choose a provider that can issue a short-lived signed JWT to this workload. Keep three identifiers distinct.

1. The input `iss` is the external provider URL. Pin that exact string and its public signing keys in Persica.
2. The input `aud` must include the Persica issuer or its token endpoint. `accepted_audiences` adds other accepted values. Leave it empty here.
3. The output `aud` names the protected API. Request it with `resource`.

### Register the Issuer and Workload

For Kubernetes, use the [ServiceAccount discovery endpoints](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#service-account-issuer-discovery) in the intended cluster. Confirm the kubectl context and the cluster CA first.

```sh
kubectl get --raw /.well-known/openid-configuration | jq '{issuer, jwks_uri}'
kubectl get --raw /openid/v1/jwks > cluster.jwks.json
jq '.keys[] | {kid, alg, kty}' cluster.jwks.json
```

On the operator host, install the verified public key set at the path below. Adapt `issuer_url` and `allowed_algorithms` to the cluster. Both subject rules must match the ServiceAccount named `reader` in the `ledger` namespace.

```toml
[[trusted_issuers]]
id = "cluster"
issuer_url = "https://kubernetes.default.svc.cluster.local"
static_jwks_file = "/etc/persica/issuers/cluster.jwks.json"
allowed_algorithms = ["RS256"]
allowed_grants = ["jwt_bearer"]
allowed_scopes = ["ledger:read"]
subject_rules = [{ kind = "exact", value = "system:serviceaccount:ledger:reader" }]
replay_policy = "single_use_token_digest"
max_token_age_seconds = 600

[[clients]]
identifier = "ledger-reader"
client_type = "web"
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
scopes = ["ledger:read"]
audience = ["https://ledger.example.test"]
federated_issuer_id = "cluster"
federated_subject_match = { kind = "exact", value = "system:serviceaccount:ledger:reader" }
max_token_lifetime_seconds = 180
tokens_per_minute = 30
```

For CI, substitute the provider URL, approved algorithms, and public keys. In both rules, use the exact subject that identifies the intended project and ref. Give the issuer a distinct `id` and reference it in `federated_issuer_id`. Register a separate client for each workload.

Choose a replay policy before [applying the registration](#on-the-operator-host). The example consumes each compact JWT once, even without `jti`. To require a unique `jti`, select `require_unique_jti`. The default `enforce_if_jti_present` permits reuse when the provider omits `jti`.

### Choose How to Refresh Signing Keys

- With `static_jwks_file`, reconcile an updated set before the provider starts signing with a new key. Keep the old public key until its last valid assertions expire, then reconcile again.
- For a publicly reachable provider, replace `static_jwks_file` with its verified HTTPS `jwks_uri`. Permit egress from each replica. Persica requires TLS 1.3 and, by default, HTTP/2. It refuses redirects and blocks private and loopback addresses by default. See the [federation settings](../reference/configuration.md#federation-settings) for a private CA or HTTP/1.1 support. Keep `allow_private_jwks_for_tests` disabled.

### Request a Token as the Workload

For an isolated Kubernetes trial, use an identity authorized to [request a token](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_token/) for this ServiceAccount. For CI, request a token from the runner for the same audience and save the compact JWT in `input.jwt`.

```sh
kubectl -n ledger create token reader \
  --audience=https://persica.example.test --duration=10m > input.jwt
```

Check the lifetime that the provider granted. With `iat` present, both the age and `exp - iat` must fit the 600-second limit. Without `iat`, the remaining lifetime must fit. Any nonempty input `scope` claim must include `ledger:read`.

```sh
curl -q -fsS --http2 --cacert /etc/persica/ca.pem \
  https://persica.example.test/oauth2/token \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer' \
  --data-urlencode 'client_id=ledger-reader' \
  --variable 'input@input.jwt' \
  --expand-data-urlencode 'assertion={{input:trim}}' \
  --data-urlencode 'scope=ledger:read' \
  --data-urlencode 'resource=https://ledger.example.test' \
  --output token.json
jq '{token_type, expires_in, scope}' token.json
```

Expect HTTP `200` and a bearer token valid for at most 180 seconds. Confirm that the ledger accepts it for read access. Ask for a distinct assertion for the next exchange. A projected token can remain unchanged across reads.

## Authenticate With Mutual TLS

On the server, add a dedicated listener to `persica.toml`. Route the advertised port directly to this listener with TLS passthrough. Use a server certificate valid for the advertised host. The public browser listener remains separate.

```toml
[mtls]
listen = "0.0.0.0:8444"
public_url = "https://mtls.persica.example.test"
client_ca_certs = ["/etc/persica/mtls/workload-ca.pem"]
reload_interval_seconds = 30
```

For a CA-issued certificate, provision the exact DNS subject alternative name below. Keep the private key on the workload. Install the issuing CA bundle on every Persica replica. Use a valid non-CA leaf that permits client authentication.

```toml
[[clients]]
identifier = "ledger-mtls"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["ledger:read"]
audience = ["https://ledger.example.test"]
tls_client_auth_san_dns = "reader.ledger.example.test"
tls_client_certificate_bound_access_tokens = true
max_token_lifetime_seconds = 180
tokens_per_minute = 30
```

For a self-signed leaf, set `allow_self_signed = true` in `[mtls]` before starting the listener. Omit `client_ca_certs` if you trust no general client CA. Replace `tls_client_auth_san_dns` with `mtls_cert_thumbprints = ["<thumbprint>"]`. Obtain the 43-character thumbprint from the verified leaf certificate.

```sh
openssl x509 -in workload-leaf.pem -outform DER \
  | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '='
```

Restart each replica to enable the listener. Confirm that discovery advertises `mtls_endpoint_aliases.token_endpoint`, then [apply the selected registration](#on-the-operator-host). Use the advertised mutual TLS endpoints for both calls below.

### Verify Certificate Binding

On the workload host, replace `/run/identity/chain.pem` and `/run/identity/key.pem` with your certificate chain and private key. Request a token as the registered client.

```sh
curl -q -fsS --http2 --cacert /etc/persica/ca.pem \
  --cert /run/identity/chain.pem --key /run/identity/key.pem \
  https://mtls.persica.example.test/oauth2/token \
  --data grant_type=client_credentials --data client_id=ledger-mtls \
  --data-urlencode 'scope=ledger:read' \
  --data-urlencode 'resource=https://ledger.example.test' \
  --output token.json
```

After the request succeeds, [introspect the token](revoke-and-introspect-tokens.md#introspect-a-token) with the same client and leaf certificate.

```sh
jq -erj .access_token token.json |
  curl -q -fsS --http2 --cacert /etc/persica/ca.pem \
    --cert /run/identity/chain.pem --key /run/identity/key.pem \
    https://mtls.persica.example.test/oauth2/introspect \
    --data client_id=ledger-mtls --data-urlencode token@- |
  jq '{active, aud, scope, cnf}'
```

Expect `"active":true` and the ledger audience. Compare `cnf["x5t#S256"]` with the leaf thumbprint. Use the [OpenSSL command](#authenticate-with-mutual-tls) with your client certificate in place of `workload-leaf.pem`. The API must check this value against the certificate presented on the API connection. After a leaf rotation, obtain a token bound to the new certificate.

## Delegate a Request Through a Gateway

Use this route when a gateway acts for a caller. The gateway authenticates with its own `private_key_jwt` assertion and supplies a separate subject token. Keep the private key on the gateway. [Register the public JWK Set](#on-the-operator-host) with this policy.

```toml
[[clients]]
identifier = "ledger-gateway"
client_type = "web"
grant_types = ["urn:ietf:params:oauth:grant-type:token-exchange"]
scopes = ["ledger:read"]
audience = ["https://ledger.example.test"]
jwks_file = "/etc/persica/clients/gateway.jwks.json"

[clients.delegation_policy]
allow_local_subject_tokens = true
max_actor_depth = 2
max_token_lifetime_seconds = 180
allowed_target_audiences = ["https://ledger.example.test"]
```

On the gateway, save a live Persica access token authorized for `ledger:read` in `subject.jwt`. Its client ID must match the gateway or its audience must overlap the gateway audience. This example assumes an unbound token. Bound inputs also require the matching proof or client certificate.

[Sign a fresh client assertion](configure-services-par-and-dpop.md#sign-the-request) with `iss` and `sub` set to `ledger-gateway` and `aud` set to the Persica issuer alone. Save the compact JWT in `client.jwt`. This registration does not require DPoP.

For an external subject, add `token_exchange` to `allowed_grants` on the [trusted issuer](#register-the-issuer-and-workload). Set `allow_local_subject_tokens = false` and add `allowed_subject_issuers = ["cluster"]` with the actual issuer ID to the gateway policy. Reconcile both entries. Save a fresh external assertion for the Persica audience in `subject.jwt`.

Exchange the two credentials. For an external JWT, change `subject_token_type` in this request to `urn:ietf:params:oauth:token-type:jwt`.

```sh
curl -q -fsS --http2 --cacert /etc/persica/ca.pem \
  https://persica.example.test/oauth2/token \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange' \
  --data-urlencode 'client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer' \
  --variable 'auth@client.jwt' \
  --expand-data-urlencode 'client_assertion={{auth:trim}}' \
  --variable 'subject@subject.jwt' \
  --expand-data-urlencode 'subject_token={{subject:trim}}' \
  --data-urlencode 'subject_token_type=urn:ietf:params:oauth:token-type:access_token' \
  --data-urlencode 'resource=https://ledger.example.test' \
  --data-urlencode 'scope=ledger:read' --output exchange.json
jq '{issued_token_type, expires_in, scope}' exchange.json
```

Expect `issued_token_type` to be `urn:ietf:params:oauth:token-type:access_token`. Check the validated claims at the API. The subject stays the same and `act` identifies the gateway. The token must expire within 180 seconds and no later than its input.

## Diagnose and Reverse a Change

Check [audit records](../reference/admin-api.md#audit-records) for `jwt_bearer_issued`, `token_exchanged`, `external_assertion_rejected`, and `mtls_client_auth_failed`.

- For `invalid_grant`, check the issuer, audience, subject, signing key, lifetime, and assertion reuse.
- For `invalid_target`, check the registered resource. For `invalid_scope`, check the client, issuer, and input token restrictions.
- For HTTP `429`, respect `Retry-After`. The workload quota applies per replica after authentication.
- For expired credentials, compare `expires_at_ms` on the client in Unix milliseconds with the job end time. The gateway JWK fields `nbf` and `exp` use Unix seconds.

To stop issuance, pause conflicting reconciliation and [suspend the client](../reference/admin-api.md#client-key-and-status-updates) from the operator host. Replace the ID for other clients.

```sh
curl -q --config admin.curl --request PUT \
  --json '{"status":"suspended"}' \
  https://admin.persica.example.test:8443/admin/v1/clients/ledger-reader/status
```

Confirm `status` and `revoked_grants`. An API that validates tokens offline can accept them until expiry. To stop a provider, suspend affected clients and reconcile the complete issuer with `enabled = false`. Keep `status = "suspended"` in any client replacements.

Restore a known-good registration and valid credentials before setting the status to `active`. Request fresh tokens. For a new registration, remove it from desired state and explicitly delete the unused entry through the [administrative API](../reference/admin-api.md#registration-operations). Omitting it from a reconciliation file leaves it registered.

To remove the mutual TLS listener, first move or suspend dependent clients. Remove `[mtls]` and restart each replica. Check `/readyz` and confirm that discovery omits `mtls_endpoint_aliases`. See [state and reloads](../reference/state-and-reloads.md) before [rolling back a deployment](roll-back-a-deployment.md).

Remove the temporary credentials and test files in the private workload directory when finished.

## Run the Local Checks

In a [development shell](../../CONTRIBUTING.md#development-environment), run the memory and PostgreSQL suites. The first command skips the PostgreSQL case. The second runs it against a disposable database.

```sh
cargo nextest run --locked -p persica-server \
  --test workloads --test e2e_workloads --test mtls_live_reload
cargo xtask verify-postgres
```

The equivalent Nix application for the second command is `nix run .#verify-postgres`.
