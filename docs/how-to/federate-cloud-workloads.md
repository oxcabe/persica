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

**On the operator host**, set `admin` to the private administrative origin, `admin_ca` to its CA certificate, and `token_file` to the owner-only file containing the raw administrative token. Save the selected registration in `workload.toml`, separate from `persica.toml`. Before replacing an existing entry, save its full desired state and referenced files.

Apply each registration with this command. Expect the JSON summary to count one created or updated client and, for a new federation, one issuer. Check for partial writes if [reconciliation](../reference/configuration.md#declarative-reconciliation) fails.

```sh
persica reconcile --file workload.toml --admin-url "$admin" \
  --admin-token-file "$token_file" --ca-bundle "$admin_ca"
```

**On the workload host**, use `jq` and curl 8.3 or later with HTTP/2 and TLS 1.3. Keep the administrative token off this host. Prepare a private directory for short-lived credentials. The examples use [curl variables](https://curl.se/docs/manpage.html#--variable) to keep token values out of command arguments.

```sh
umask 077
run=$(mktemp -d)
issuer=https://persica.example.test
ca=/etc/persica/ca.pem
curl -fsS --http2 --cacert "$ca" "$issuer/.well-known/oauth-authorization-server" \
  | jq '{issuer, token_endpoint, mtls_endpoint_aliases}'
```

Confirm the exact issuer and advertised endpoints before sending a credential. Stop on any command failure. A previous token file can remain after a failed request.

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

Choose a replay policy before [applying the registration](#prepare-the-operator-and-workload-environments). The example consumes each compact JWT once, even without `jti`. To require a unique `jti`, select `require_unique_jti`. The default `enforce_if_jti_present` permits reuse when the provider omits `jti`.

### Choose How to Refresh Signing Keys

- With `static_jwks_file`, reconcile an updated set before the provider starts signing with a new key. Keep the old public key until its last valid assertions expire, then reconcile again.
- For a publicly reachable provider, replace `static_jwks_file` with its verified HTTPS `jwks_uri`. Permit egress from each replica. Persica requires TLS 1.3 and, by default, HTTP/2. It refuses redirects and blocks private and loopback addresses by default. See the [federation settings](../reference/configuration.md#federation-settings) for a private CA or HTTP/1.1 support. Keep `allow_private_jwks_for_tests` disabled.

### Request a Token as the Workload

For an isolated Kubernetes trial, use an identity authorized to [request a token](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_token/) for this ServiceAccount. For CI, request a token from the runner for the same audience and save the compact JWT in `$run/input.jwt`.

```sh
kubectl -n ledger create token reader --audience="$issuer" --duration=10m \
  > "$run/input.jwt"
```

Check the lifetime that the provider granted. With `iat` present, both the age and `exp - iat` must fit the 600-second limit. Without `iat`, the remaining lifetime must fit. Any nonempty input `scope` claim must include `ledger:read`.

```sh
curl -fsS --http2 --cacert "$ca" "$issuer/oauth2/token" \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer' \
  --data-urlencode 'client_id=ledger-reader' \
  --variable "input@$run/input.jwt" --expand-data-urlencode 'assertion={{input:trim}}' \
  --data-urlencode 'scope=ledger:read' \
  --data-urlencode 'resource=https://ledger.example.test' \
  --output "$run/token.json"
jq '{token_type, expires_in, scope}' "$run/token.json"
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

Restart each replica to enable the listener. Confirm that discovery advertises `mtls_endpoint_aliases.token_endpoint`, then [apply the selected registration](#prepare-the-operator-and-workload-environments). On the workload, set `mtls` to the advertised mutual TLS origin and set `cert` and `key` to the certificate chain and private key paths.

```sh
mtls=https://mtls.persica.example.test
cert=/run/identity/chain.pem
key=/run/identity/key.pem
client=ledger-mtls
```

### Verify Certificate Binding

Request a token and [introspect it](revoke-and-introspect-tokens.md#introspect-a-token) as the same client. Keep the same leaf certificate for both calls.

```sh
curl -fsS --http2 --cacert "$ca" --cert "$cert" --key "$key" \
  "$mtls/oauth2/token" --data-urlencode 'grant_type=client_credentials' \
  --data-urlencode "client_id=$client" --data-urlencode 'scope=ledger:read' \
  --data-urlencode 'resource=https://ledger.example.test' \
  --output "$run/token.json"
jq -ej '.access_token' "$run/token.json" > "$run/access.token"

curl -fsS --http2 --cacert "$ca" --cert "$cert" --key "$key" \
  "$mtls/oauth2/introspect" --data-urlencode "client_id=$client" \
  --data-urlencode "token@$run/access.token" \
  | jq '{active, aud, scope, cnf}'
```

Expect `"active":true` and the ledger audience. Compare `cnf["x5t#S256"]` with the leaf thumbprint from the [OpenSSL command](#authenticate-with-mutual-tls). The API must check this value against the certificate presented on the API connection. After a leaf rotation, obtain a token bound to the new certificate.

## Delegate a Request Through a Gateway

Use this route when a gateway acts for a caller. The gateway authenticates with its own `private_key_jwt` assertion and supplies a separate subject token. Keep the private key on the gateway. [Register the public JWK Set](#prepare-the-operator-and-workload-environments) with this policy.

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

On the gateway, save a live Persica access token authorized for `ledger:read` in `$run/subject.jwt`. Its client ID must match the gateway or its audience must overlap the gateway audience. This example assumes an unbound token. Bound inputs also require the matching proof or client certificate.

[Sign a fresh client assertion](configure-services-par-and-dpop.md#sign-the-request) with `iss` and `sub` set to `ledger-gateway` and `aud` set to the Persica issuer alone. Save the compact JWT in `$run/client.jwt`. This registration does not require DPoP.

```sh
subject_type=urn:ietf:params:oauth:token-type:access_token
```

For an external subject, add `token_exchange` to `allowed_grants` on the [trusted issuer](#register-the-issuer-and-workload). Set `allow_local_subject_tokens = false` and add `allowed_subject_issuers = ["cluster"]` with the actual issuer ID to the gateway policy. Reconcile both entries. Save a fresh external assertion for the Persica audience in `$run/subject.jwt` and set `subject_type=urn:ietf:params:oauth:token-type:jwt`.

```sh
curl -fsS --http2 --cacert "$ca" "$issuer/oauth2/token" \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange' \
  --data-urlencode 'client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer' \
  --variable "auth@$run/client.jwt" --expand-data-urlencode 'client_assertion={{auth:trim}}' \
  --variable "subject@$run/subject.jwt" --expand-data-urlencode 'subject_token={{subject:trim}}' \
  --data-urlencode "subject_token_type=$subject_type" \
  --data-urlencode 'resource=https://ledger.example.test' \
  --data-urlencode 'scope=ledger:read' --output "$run/exchange.json"
jq '{issued_token_type, expires_in, scope}' "$run/exchange.json"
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
curl -fsS --http2 --cacert "$admin_ca" --variable "token@$token_file" \
  --expand-header 'Authorization: Bearer {{token:trim}}' \
  --request PUT --json '{"status":"suspended"}' \
  "$admin/admin/v1/clients/ledger-reader/status"
```

Confirm `status` and `revoked_grants`. An API that validates tokens offline can accept them until expiry. To stop a provider, suspend affected clients and reconcile the complete issuer with `enabled = false`. Keep `status = "suspended"` in any client replacements.

Restore a known-good registration and valid credentials before setting the status to `active`. Request fresh tokens. For a new registration, remove it from desired state and explicitly delete the unused entry through the [administrative API](../reference/admin-api.md#registration-operations). Omitting it from a reconciliation file leaves it registered.

To remove the mutual TLS listener, first move or suspend dependent clients. Remove `[mtls]` and restart each replica. Check `/readyz` and confirm that discovery omits `mtls_endpoint_aliases`. See [state and reloads](../reference/state-and-reloads.md) before [rolling back a deployment](roll-back-a-deployment.md).

Remove the temporary credentials and test files in `$run` when finished.

## Run the Local Checks

In a [development shell](../../CONTRIBUTING.md#development-environment), run the memory and PostgreSQL suites. The first command skips the PostgreSQL case. The second runs it against a disposable database.

```sh
cargo nextest run --locked -p persica-server \
  --test workloads --test e2e_workloads --test mtls_live_reload
cargo xtask verify-postgres
```

The equivalent Nix application for the second command is `nix run .#verify-postgres`.
